// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ErrAuthority: an entry its signer may not sign at its position (the
// design's table "Operations and who may sign them").
var ErrAuthority = errors.New("orglog: not the signer's authority")

// Machine is a key the log admits: its machine name, person and groups.
type Machine struct {
	Key     string   // KeyID
	Machine string   // name
	Person  string   // email
	Groups  []string // ONEGROUP: the root's
	Entry   string   // the id of the entry that added it
}

// Admin is a delegated admin device key (the machine's org key).
type Admin struct {
	Key, Person, Machine string
}

// Passkey is an approver key: a person's passkey the root enrolled: it signs grant acts
// (client/orgid VerifyPasskeyAct) and nothing else: no entry, no session,
// no admin.
type Passkey struct {
	Key          string // KeyID
	Person       string
	RPID, Origin string   // both empty: a phone app's key (App)
	Scope        []string // WHERE/SERVICE places; empty: every service of Person
	Pub          *ecdsa.PublicKey
}

// App reports whether k is a phone app's key: it signs a grant act's
// challenge with ECDSA itself, with no WebAuthn assertion around it.
func (k Passkey) App() bool { return k.RPID == "" && k.Origin == "" }

// InScope reports whether the root's delegation lets k answer for the
// service at where (spec/phoneapprove ScopedOnly).
func (k Passkey) InScope(where, service string) bool {
	return len(k.Scope) == 0 || slices.Contains(k.Scope, where+"/"+service)
}

// validScope: each place is WHERE/SERVICE, WHERE a machine: or group:
// name, none twice.
func validScope(scope []string) bool {
	for i, p := range scope {
		w, svc, ok := strings.Cut(p, "/")
		k, n, kok := strings.Cut(w, ":")
		if !ok || !kok || n == "" || svc == "" || (k != "machine" && k != "group") || strings.ContainsAny(n+svc, " /:\x00") || slices.Contains(scope[:i], p) {
			return false
		}
	}
	return true
}

// Person is a member or a guest.
type Person struct {
	Email string
	Guest bool
}

// Place names a service's approvers: the service and the place it runs.
type Place struct{ Service, Place string }

// oneShot is an invite or add-code key the log authorised.
type oneShot struct {
	op      string // OpInvite or OpCode
	person  string
	guest   bool
	groups  []string
	expires time.Time
	used    bool
}

// State is what a log admits: the result of its chosen chain, less every
// valid removal seen on any branch.
type State struct {
	Org      string // the genesis id
	Name     string
	Root     string   // the root's KeyID
	Recovery []string // the recovery keys' KeyIDs
	Domains  []string
	Persons  map[string]Person
	Machines map[string]Machine // by KeyID
	Admins   map[string]Admin   // by KeyID
	// Approvers: the persons the root named for a service.
	Approvers map[Place][]string
	// ApproverCaps: the longest grant the root lets the approvers of a
	// service sign (Approvers.MaxS); absent: no cap.
	ApproverCaps map[Place]time.Duration
	// ApproverKeys: the passkeys the root enrolled, by KeyID; a removed
	// one is in Removed.
	ApproverKeys map[string]Passkey
	// Removed: every key that signs and admits nothing more (removed
	// machines, rotated roots); Undelegated: the admin keys that sign as
	// admins no more (their machines stay members); RemovedPersons the
	// same for persons. None ever shrinks.
	Removed        map[string]bool
	Undelegated    map[string]bool
	RemovedPersons map[string]bool

	keys     map[string]crypto.PublicKey // every signer's key, by KeyID
	oneShots map[string]*oneShot
}

func newState() *State {
	return &State{
		Persons: map[string]Person{}, Machines: map[string]Machine{}, Admins: map[string]Admin{},
		Approvers: map[Place][]string{}, ApproverCaps: map[Place]time.Duration{}, ApproverKeys: map[string]Passkey{}, Removed: map[string]bool{}, Undelegated: map[string]bool{}, RemovedPersons: map[string]bool{},
		keys: map[string]crypto.PublicKey{}, oneShots: map[string]*oneShot{},
	}
}

func (s *State) clone() *State {
	c := *s
	c.Persons, c.Machines, c.Admins = maps.Clone(s.Persons), maps.Clone(s.Machines), maps.Clone(s.Admins)
	c.Approvers, c.Removed, c.RemovedPersons = maps.Clone(s.Approvers), maps.Clone(s.Removed), maps.Clone(s.RemovedPersons)
	c.ApproverCaps = maps.Clone(s.ApproverCaps)
	c.Undelegated, c.ApproverKeys = maps.Clone(s.Undelegated), maps.Clone(s.ApproverKeys)
	c.keys = maps.Clone(s.keys)
	c.oneShots = make(map[string]*oneShot, len(s.oneShots))
	for k, o := range s.oneShots {
		oc := *o
		c.oneShots[k] = &oc
	}
	return &c
}

// Admits is the machine key's entry when the log admits it: added on the
// chosen chain, neither it nor its person removed on any branch.
func (s *State) Admits(key string) (Machine, bool) {
	m, ok := s.Machines[key]
	if !ok || s.Removed[key] || s.RemovedPersons[m.Person] {
		return Machine{}, false
	}
	return m, true
}

// ApproverKeyOf is the passkey whose KeyID is key when the log admits it:
// enrolled on the chosen chain, neither it nor its person removed on any
// branch.
func (s *State) ApproverKeyOf(key string) (Passkey, bool) {
	k, ok := s.ApproverKeys[key]
	if !ok || s.RemovedPersons[k.Person] { // a removed key is deleted (apply, removeEverywhere)
		return Passkey{}, false
	}
	return k, true
}

// OneShot is the op (OpInvite or OpCode), person and use of the one-shot
// key whose KeyID is key; ok false when the log names no such key (a
// sequencer's check before it appends the key's join or redeem).
func (s *State) OneShot(key string) (op, person string, used, ok bool) {
	o := s.oneShots[key]
	if o == nil {
		return "", "", false, false
	}
	return o.op, o.person, o.used, true
}

// ApproversOf is the persons the root named to approve grants to service
// at place.
func (s *State) ApproversOf(service, place string) []string {
	return slices.Clone(s.Approvers[Place{service, place}])
}

// root reports whether by is the root or a recovery key: the fork choice's
// first rank.
func (s *State) rootRank(by string) bool {
	return by == s.Root || slices.Contains(s.Recovery, by)
}

// revocation is a signer an entry revokes (undelegate, rotate, and a
// removal by the root or an admin): every other entry of that signer that
// is not in the revocation's own prefix is refused (MemberLog.tla
// NotRevoked).
type revocation struct{ signer, at string }

func authErr(e *Entry, why string, a ...any) error {
	return fmt.Errorf("%w: %s entry %d: %s", ErrAuthority, e.Op, e.N, fmt.Sprintf(why, a...))
}

// apply checks e on s (its parent's state; parent is the parent's id and
// n, or "" for genesis) and, when e is valid there, applies it. It
// returns the revocations e makes. s is unchanged on an error.
func (s *State) apply(e *Entry, parent string, n uint64, verified map[string]bool) ([]revocation, error) {
	if parent == "" {
		if e.Op != OpGenesis || e.N != 1 || e.Prev != ZeroID || e.Org != "" {
			return nil, authErr(e, "the first entry is a genesis at n 1 on the zero id")
		}
	} else if e.Op == OpGenesis || e.Prev != parent || e.N != n+1 || e.Org != s.Org {
		return nil, authErr(e, "prev, n or org does not follow entry %d", n)
	}
	// The signer's key: genesis names its own root; otherwise the log
	// bound it earlier. A removed or rotated key signs nothing.
	pub, ok := s.keys[e.By]
	var g Genesis
	if e.Op == OpGenesis {
		if err := e.decode(&g); err != nil {
			return nil, err
		}
		p, id, err := decodeKey(g.Root)
		if err != nil {
			return nil, err
		}
		pub, ok = p, id == e.By
	}
	if !ok || s.Removed[e.By] {
		return nil, authErr(e, "signer %s is no key of the log", short(e.By))
	}
	if !verified[e.id] {
		if err := e.Verify(pub); err != nil {
			return nil, err
		}
		verified[e.id] = true
	}
	_, admin := s.Admins[e.By]
	root := e.By == s.Root
	rootOrAdmin := root || admin
	switch e.Op {
	case OpGenesis:
		if g.Name == "" || len(g.Recovery) != 2 {
			return nil, authErr(e, "a name and two recovery keys")
		}
		rec := make([]string, 2)
		recPub := make([]crypto.PublicKey, 2)
		for i, k := range g.Recovery {
			p, id, err := decodeKey(k)
			if err != nil {
				return nil, err
			}
			rec[i], recPub[i] = id, p
		}
		if rec[0] == rec[1] || slices.Contains(rec, e.By) {
			return nil, authErr(e, "two recovery keys, apart from the root")
		}
		s.Org, s.Name, s.Root, s.Recovery, s.Domains = e.id, g.Name, e.By, rec, slices.Clone(g.Domains)
		s.keys[e.By], s.keys[rec[0]], s.keys[rec[1]] = pub, recPub[0], recPub[1]
		return nil, nil

	case OpRotate:
		var b Rotate
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		p, id, err := decodeKey(b.Root)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(s.Recovery, e.By) {
			return nil, authErr(e, "only a recovery key named in genesis rotates")
		}
		if s.fresh(id) != nil || slices.Contains(s.Recovery, id) {
			return nil, authErr(e, "the new root is a key the log has seen")
		}
		old := s.Root
		s.Root, s.keys[id] = id, p
		s.Removed[old] = true
		return []revocation{{old, e.id}}, nil

	case OpDelegate:
		var b Delegate
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		p, id, err := decodeKey(b.Key)
		if err != nil {
			return nil, err
		}
		if !root { // PEOPLE: an admin never delegates
			return nil, authErr(e, "only the root delegates")
		}
		if _, ok := s.Persons[b.Person]; !ok || b.Machine == "" {
			return nil, authErr(e, "the admin's person is in the log, its machine named")
		}
		if _, ok := s.Admins[id]; ok || s.Removed[id] || s.Undelegated[id] || id == s.Root || slices.Contains(s.Recovery, id) || s.oneShots[id] != nil {
			return nil, authErr(e, "key %s is an admin, a removed or undelegated key, the root, a recovery or one-shot key", short(id))
		}
		s.Admins[id], s.keys[id] = Admin{id, b.Person, b.Machine}, p
		return nil, nil

	case OpUndelegate:
		var b Undelegate
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !root {
			return nil, authErr(e, "only the root undelegates")
		}
		if _, ok := s.Admins[b.Key]; !ok {
			return nil, authErr(e, "%s is no admin", short(b.Key))
		}
		delete(s.Admins, b.Key)                 // undelegated
		s.Undelegated[b.Key] = true             // undelegated: never an admin again
		return []revocation{{b.Key, e.id}}, nil // undelegated: on every branch

	case OpPersonAdd:
		var b PersonAdd
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin adds a person")
		}
		if err := s.newPerson(b.Email); err != nil {
			return nil, authErr(e, "%v", err)
		}
		s.Persons[b.Email] = Person(b)
		return nil, nil

	case OpPersonRemove:
		var b PersonRemove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if _, ok := s.Persons[b.Email]; !ok {
			return nil, authErr(e, "%s is no person", b.Email)
		}
		if s.isAdminPerson(b.Email) {
			return nil, authErr(e, "%s holds an admin key: undelegate it first", b.Email)
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin removes a person")
		}
		var revs []revocation
		for _, k := range slices.Sorted(maps.Keys(s.Machines)) {
			if s.Machines[k].Person == b.Email {
				delete(s.Machines, k)
				s.Removed[k] = true
				revs = append(revs, revocation{k, e.id})
			}
		}
		for _, o := range s.oneShots {
			if o.person == b.Email {
				o.used = true
			}
		}
		delete(s.Persons, b.Email)
		s.RemovedPersons[b.Email] = true
		return revs, nil

	case OpMachineAdd:
		var b MachineAdd
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin adds a machine")
		}
		return nil, s.addMachine(e, b.Key, b.Machine, b.Person, b.Groups, nil)

	case OpMachineRemove:
		var b MachineRemove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		m, ok := s.Machines[b.Key]
		if !ok {
			return nil, authErr(e, "%s is no machine", short(b.Key))
		}
		own, mine := s.Machines[e.By]
		if !rootOrAdmin && !(mine && own.Person == m.Person) {
			return nil, authErr(e, "the root, an admin or a machine of %s removes its machine", m.Person)
		}
		delete(s.Machines, b.Key)
		delete(s.Admins, b.Key)
		s.Removed[b.Key] = true
		if !rootOrAdmin {
			return nil, nil // a machine's removal denies; it revokes on no other branch
		}
		return []revocation{{b.Key, e.id}}, nil

	case OpMachineMove:
		var b MachineMove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		m, ok := s.Machines[b.Key]
		if !ok {
			return nil, authErr(e, "%s is no machine", short(b.Key))
		}
		if !root {
			return nil, authErr(e, "only the root moves a machine (ONEGROUP)")
		}
		m.Groups = slices.Clone(b.Groups)
		s.Machines[b.Key] = m
		return nil, nil

	case OpInvite:
		var b Invite
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin invites")
		}
		if s.RemovedPersons[b.Email] || b.Email == "" {
			return nil, authErr(e, "%q was removed", b.Email)
		}
		return nil, s.addOneShot(e, b.Key, b.Expires, &oneShot{op: OpInvite, person: b.Email, guest: b.Guest, groups: slices.Clone(b.Groups)})

	case OpCode:
		var b Code
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if _, ok := s.Persons[b.Person]; !ok {
			return nil, authErr(e, "%s is no person", b.Person)
		}
		own, mine := s.Machines[e.By]
		if !rootOrAdmin && !(mine && own.Person == b.Person && subset(b.Groups, own.Groups)) {
			return nil, authErr(e, "the root, an admin or a machine of %s within its own groups makes a code", b.Person)
		}
		return nil, s.addOneShot(e, b.Key, b.Expires, &oneShot{op: OpCode, person: b.Person, groups: slices.Clone(b.Groups)})

	case OpJoin, OpRedeem:
		var b Join
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		o := s.oneShots[e.By]
		want := map[string]string{OpJoin: OpInvite, OpRedeem: OpCode}[e.Op]
		if o == nil || o.op != want {
			return nil, authErr(e, "signed by no %s key", want)
		}
		if o.used {
			return nil, authErr(e, "the %s key was used", want)
		}
		var np *Person // a join's person, added with its first machine
		if e.Op == OpJoin {
			if s.RemovedPersons[o.person] {
				return nil, authErr(e, "%s was removed", o.person)
			}
			if _, ok := s.Persons[o.person]; !ok {
				np = &Person{o.person, o.guest}
			}
		}
		if err := s.addMachine(e, b.Key, b.Machine, o.person, o.groups, np); err != nil {
			return nil, err
		}
		o.used = true
		return nil, nil

	case OpApprovers:
		var b Approvers
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !root {
			return nil, authErr(e, "only the root names approvers")
		}
		if b.Service == "" {
			return nil, authErr(e, "no service")
		}
		s.Approvers[Place{b.Service, b.Place}] = slices.Clone(b.Persons)
		delete(s.ApproverCaps, Place{b.Service, b.Place})
		if b.MaxS > 0 {
			s.ApproverCaps[Place{b.Service, b.Place}] = time.Duration(b.MaxS) * time.Second
		}
		return nil, nil

	case OpApproverKey:
		var b ApproverKey
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		p, id, err := decodeKey(b.Key)
		if err != nil {
			return nil, err
		}
		pub, es := p.(*ecdsa.PublicKey)
		u, uerr := url.Parse(b.Origin)
		switch {
		case !root:
			return nil, authErr(e, "only the root enrols an approver key")
		case !es:
			return nil, authErr(e, "an approver key is a P-256 passkey (ES256)")
		case !validScope(b.Scope):
			return nil, authErr(e, "a scope of WHERE/SERVICE places (machine:NAME or group:NAME)")
		case b.RPID == "" && b.Origin == "": // a phone app's key: delegated for named services only
			if len(b.Scope) == 0 {
				return nil, authErr(e, "a phone app's approver key needs a scope")
			}
		case b.RPID == "" || uerr != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil:
			return nil, authErr(e, "an RP id and an https origin")
		}
		if _, ok := s.Persons[b.Person]; !ok {
			return nil, authErr(e, "%s is no person", b.Person)
		}
		if err := s.fresh(id); err != nil {
			return nil, authErr(e, "%v", err)
		}
		s.ApproverKeys[id] = Passkey{Key: id, Person: b.Person, RPID: b.RPID, Origin: b.Origin, Scope: slices.Clone(b.Scope), Pub: pub}
		return nil, nil

	case OpApproverKeyRemove:
		var b ApproverKeyRemove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !root {
			return nil, authErr(e, "only the root removes an approver key")
		}
		if _, ok := s.ApproverKeys[b.Key]; !ok {
			return nil, authErr(e, "%s is no approver key", short(b.Key))
		}
		delete(s.ApproverKeys, b.Key)
		s.Removed[b.Key] = true
		return nil, nil
	}
	return nil, authErr(e, "unknown op")
}

// fresh: id is no key the log has bound or removed.
func (s *State) fresh(id string) error {
	if _, ok := s.keys[id]; ok || s.Removed[id] || s.ApproverKeys[id].Key != "" {
		return fmt.Errorf("key %s is already in the log", short(id))
	}
	return nil
}

func (s *State) newPerson(email string) error {
	if email == "" {
		return errors.New("no email")
	}
	if _, ok := s.Persons[email]; ok || s.RemovedPersons[email] {
		return fmt.Errorf("%s is in the log or was removed", email)
	}
	return nil
}

func (s *State) isAdminPerson(email string) bool {
	for _, a := range s.Admins {
		if a.Person == email {
			return true
		}
	}
	return false
}

// addMachine adds key for person (np: the person too, a join's).
func (s *State) addMachine(e *Entry, key, name, person string, groups []string, np *Person) error {
	p, id, err := decodeKey(key)
	if err != nil {
		return err
	}
	if _, ok := s.Persons[person]; !ok && np == nil {
		return authErr(e, "%s is no person", person)
	}
	if err := s.fresh(id); err != nil {
		return authErr(e, "%v", err)
	}
	if name == "" {
		return authErr(e, "no machine name")
	}
	for _, m := range s.Machines {
		if m.Machine == name {
			return authErr(e, "machine name %s is taken", name)
		}
	}
	if np != nil {
		s.Persons[person] = *np
	}
	s.Machines[id] = Machine{id, name, person, slices.Clone(groups), e.id}
	s.keys[id] = p
	return nil
}

func (s *State) addOneShot(e *Entry, key, expires string, o *oneShot) error {
	p, id, err := decodeKey(key)
	if err != nil {
		return err
	}
	if err := s.fresh(id); err != nil {
		return authErr(e, "%v", err)
	}
	t, err := time.Parse(time.RFC3339, expires)
	if err != nil {
		return authErr(e, "expires: %v", err)
	}
	o.expires = t
	s.oneShots[id], s.keys[id] = o, p
	return nil
}

func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
