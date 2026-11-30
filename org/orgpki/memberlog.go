// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The issuer as the member log's sequencer, never its authority (nfltr
// docs/decisions/root-held-membership-2026-11-28.md section 3; lane RH3;
// spec/onegroup/GroupIssuer.tla, spec/people/People.tla): the issuer
// appends an entry another signer signed (the root, an admin, a join's or
// a redeem's one-shot key) only on the head it names (compare-and-set,
// client/orglog Log.Append), refuses a stale one with the newer entries,
// signs no entry, and certifies only a key its log admits, by the log's
// name, person and groups.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// ErrNoMemberLog: the issuer holds no member log (an organisation made
// before lane RH3): it sequences nothing.
var ErrNoMemberLog = errors.New("org: the issuer holds no member log")

// LogAppend is an entry for the issuer to append (Request.Log): any
// signer's (a code, an invite, a move, a removal, approvers).
type LogAppend struct {
	Line []byte `json:"line"`
}

// LogAnswer is where the log stands after an append: Appended, or the
// entries the signer's copy lacks (Newer: the issuer's chain after the
// signer's head, the whole chain when that head is not on it), so it
// catches up and signs again on Head.
type LogAnswer struct {
	Appended bool     `json:"appended,omitempty"`
	Head     string   `json:"head"`
	N        uint64   `json:"n"`
	Newer    [][]byte `json:"newer,omitempty"`
}

// CheckpointPost is a checkpoint of the member log for the issuer to
// carry (Request.Checkpoint; lane CHECKPOINT): the root's or an admin's
// (orglog.Checkpoint). The issuer signs none: it can only withhold one,
// and a withheld checkpoint lapses (the fleet fails closed).
type CheckpointPost struct {
	Line []byte `json:"line"`
}

// memberLog is the issuer's copy of the member log.
type memberLog struct {
	log   *orglog.Log // nil: none yet (a genesis begins it)
	org   string      // the genesis id
	lines [][]byte    // every line kept (sink), genesis first
	sink  Sink
	cp    *orglog.Checkpoint // the newest checkpoint carried (TakeCheckpoint); nil: none
}

// TakeCheckpoint keeps line, a checkpoint the issuer's log supports
// (orglog.Log.CheckCheckpoint), when it is newer than the one held: the
// mailbox MemberLogMailbox and an enrolment's answer carry it. took: it
// is the one held now.
func (i *Issuer) TakeCheckpoint(line []byte) (took bool, err error) {
	c, err := orglog.ParseCheckpoint(line)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return false, ErrNoMemberLog
	}
	if err := i.mlog.log.CheckCheckpoint(c); err != nil {
		return false, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if h := i.mlog.cp; h != nil && !c.Time().After(h.Time()) && i.mlog.log.CheckCheckpoint(h) == nil {
		return false, nil
	}
	i.mlog.cp = c
	return true, nil
}

// Checkpoint is the newest checkpoint the issuer carries (nil: none).
func (i *Issuer) Checkpoint() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() || i.mlog.cp == nil {
		return nil
	}
	return i.mlog.cp.Line()
}

// held: the issuer sequences a member log. Callers hold mu.
func (i *Issuer) held() bool { return i.mlog != nil && i.mlog.log != nil }

// logOpts are CertifyIssuer's options for i's next certificate: the
// member-log marker once i holds a log or its certificate carries it (it
// is never taken back), else none (lane LOGMIGRATE). Callers hold mu.
func (i *Issuer) logOpts() []IssuerOption {
	if i.held() || i.cert != nil && orgid.NamesMemberLog(i.cert) {
		return nil
	}
	return []IssuerOption{WithoutMemberLog()}
}

// TakeMemberLog makes the issuer the sequencer of the member log lines
// (none: the first appended line, the root's genesis, begins it): its
// genesis must name the issuer's root, or its chain have rotated to it.
// sink stores an appended line durably before the issuer acts on it
// (orgissuer's MemberLogFile).
func (i *Issuer) TakeMemberLog(lines [][]byte, sink Sink) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.mlog = &memberLog{sink: sink}
	if len(lines) == 0 {
		return nil
	}
	l, org, err := pinMemberLog(i.root.PublicKey, lines)
	if err != nil {
		return err
	}
	i.mlog.log, i.mlog.org, i.mlog.lines = l, org, slices.Clone(lines)
	return nil
}

// PinMemberLog is the log of lines whose genesis names root as its root,
// or whose chain rotated to it (a holder's copy: the relay can withhold
// entries, never forge one).
func PinMemberLog(root crypto.PublicKey, lines [][]byte) (*orglog.Log, error) {
	l, _, err := pinMemberLog(root, lines)
	return l, err
}

// LogID is l's id, its genesis entry's ("" without one).
func LogID(l *orglog.Log) string {
	ch := l.Chain()
	if len(ch) == 0 {
		return ""
	}
	e, err := orglog.Parse(ch[0])
	if err != nil {
		return ""
	}
	return e.ID()
}

// pinMemberLog is the log of lines whose genesis names root as its root,
// or whose chain rotated to it, and its id.
func pinMemberLog(root crypto.PublicKey, lines [][]byte) (*orglog.Log, string, error) {
	want, err := orglog.EncodeKey(root)
	if err != nil {
		return nil, "", err
	}
	id, err := orglog.KeyID(root)
	if err != nil {
		return nil, "", err
	}
	for _, line := range lines {
		e, err := orglog.Parse(line)
		if err != nil || e.Op != orglog.OpGenesis {
			continue
		}
		var g orglog.Genesis
		if json.Unmarshal(e.Body, &g) != nil {
			continue
		}
		l := orglog.New(e.ID())
		if err := l.Merge(lines...); err != nil {
			return nil, "", err
		}
		if g.Root != want && l.State().Root != id {
			return nil, "", errors.New("org: the member log is not of the organisation's root")
		}
		return l, e.ID(), nil
	}
	return nil, "", errors.New("org: the member log has no genesis")
}

// MemberLog is the issuer's chain, genesis first (the mailbox
// MemberLogMailbox, an enrolment's answer): nil when it holds none.
func (i *Issuer) MemberLog() [][]byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return nil
	}
	return i.mlog.log.Chain()
}

// MemberLogState is what the issuer's log admits; nil when it holds none.
func (i *Issuer) MemberLogState() *orglog.State {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return nil
	}
	return i.mlog.log.State()
}

// AppendLog appends line on the log's head (GroupIssuer.tla AppendEntry,
// People.tla AppendJoin, AppendRedeem). A line signed on another head is
// refused with orglog.ErrStale and the answer's Newer (People.tla Stale);
// a line on the chain already is answered Appended again (a lost answer).
// A move or a removal then lists the key's leaves in the next CRL.
func (i *Issuer) AppendLog(line []byte, now time.Time) (LogAnswer, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.appendLog(line, now)
}

// appendLog is AppendLog; callers hold mu.
func (i *Issuer) appendLog(line []byte, now time.Time) (LogAnswer, error) {
	if i.mlog == nil {
		return LogAnswer{}, ErrNoMemberLog
	}
	e, err := orglog.Parse(line)
	if err != nil {
		return LogAnswer{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if !i.held() { // the root's genesis begins the log (nfltr org init; an organisation made before lane RH3)
		l, org, err := pinMemberLog(i.root.PublicKey, [][]byte{line})
		if err != nil {
			return LogAnswer{}, fmt.Errorf("%w: %v", ErrRefused, err)
		}
		if err := i.mlog.sink(line); err != nil {
			return LogAnswer{}, err
		}
		i.mlog.log, i.mlog.org, i.mlog.lines = l, org, [][]byte{bytes.Clone(line)}
		return i.logAnswer(true, e), nil
	}
	if i.onChain(e) {
		return i.logAnswer(true, e), nil
	}
	before := i.mlog.log.State()
	if err := i.mlog.log.Append(line, now); err != nil {
		a := LogAnswer{}
		if errors.Is(err, orglog.ErrStale) {
			a = i.logAnswer(false, e)
		}
		return a, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if err := i.mlog.sink(line); err != nil { // not kept: the log as it was
		l := orglog.New(i.mlog.org)
		_ = l.Merge(i.mlog.lines...)
		i.mlog.log = l
		return LogAnswer{}, err
	}
	i.mlog.lines = append(i.mlog.lines, bytes.Clone(line))
	if err := i.applyLogged(before, i.mlog.log.State(), now); err != nil {
		return LogAnswer{}, err
	}
	return i.logAnswer(true, e), nil
}

// onChain: e is on the log's chosen chain. Callers hold mu.
func (i *Issuer) onChain(e *orglog.Entry) bool {
	return slices.ContainsFunc(i.mlog.log.Chain(), func(line []byte) bool { return bytes.Equal(line, e.Line()) })
}

// logAnswer is the answer to e: the head, and when e was not appended the
// chain after e's prev (all of it when e's prev is not on it). Callers
// hold mu.
func (i *Issuer) logAnswer(appended bool, e *orglog.Entry) LogAnswer {
	head, n := i.mlog.log.Head()
	a := LogAnswer{Appended: appended, Head: head, N: n}
	if appended {
		return a
	}
	ch := i.mlog.log.Chain()
	from := 0
	for k, line := range ch {
		if p, err := orglog.Parse(line); err == nil && p.ID() == e.Prev {
			from = k + 1
		}
	}
	a.Newer = ch[from:]
	return a
}

// applyLogged makes the issuer's leaves follow what an append changed:
// a key the log no longer admits has its name revoked (every leaf listed
// in the next CRL); a key whose groups changed has its leaves listed as a
// move's (they renew into the new groups). GroupIssuer.tla CRL (mutants
// move-keeps-old-cert, removal-not-listed). Callers hold mu.
func (i *Issuer) applyLogged(before, after *orglog.State, now time.Time) error {
	for key, m := range before.Machines {
		if _, ok := before.Admits(key); !ok {
			continue
		}
		n := i.names[m.Machine]
		if n == nil || n.revoked || !i.nameHasKey(n, key) {
			continue
		}
		a, ok := after.Admits(key)
		switch {
		case !ok:
			if err := i.revokeName(m.Machine, now); err != nil {
				return err
			}
		case ok && !sameGroups(a.Groups, n.groups):
			if err := i.commit(Entry{Time: now, Act: ActRegrouped, Name: m.Machine, Groups: slices.Clone(a.Groups), Serial: n.serials[len(n.serials)-1]}); err != nil {
				return err
			}
			traceLine(map[string]any{"ev": "regroup", "o": i.orgID, "n": m.Machine, "t": now.Unix()})
			groupLine(map[string]any{"ev": "move", "o": i.orgID, "n": m.Machine, "s": n.serials[len(n.serials)-1], "gs": a.Groups, "t": now.Unix()})
		}
	}
	return nil
}

// nameHasKey: a leaf of n's was for the log key (a KeyID). Callers hold mu.
func (i *Issuer) nameHasKey(n *nameRec, key string) bool {
	for _, sn := range n.serials {
		if c := i.certs[sn]; c != nil && c.key == "sha256:"+key { // orgid.KeyFingerprint
			return true
		}
	}
	return false
}

// logGate is the leaf's check under a member log (GroupIssuer.tla Issue,
// LeafLogged): the log must admit pub; the leaf takes the log's name,
// person and groups (a renewal after a move: the new groups; mutants
// leaf-unlogged-key, leaf-removed-key, renew-old-groups); a person the
// leaf names must be the log's (a join's leaf names it, a redeemed
// server's names none, as a token's did). Without a log
// the issuer's own records stand, as before lane RH3. Callers hold mu.
func (i *Issuer) logGate(name string, groups []string, dev Device, pub crypto.PublicKey) (string, []string, Device, error) {
	if !i.held() {
		return name, groups, dev, nil
	}
	key, err := orglog.KeyID(pub)
	if err != nil {
		return "", nil, Device{}, err
	}
	m, ok := i.mlog.log.State().Admits(key)
	if !ok {
		return "", nil, Device{}, fmt.Errorf("the organisation's member log does not admit this key (%s): a leaf only for a key the log holds", orgid.KeyFingerprint(pub))
	}
	if m.Machine != name {
		return "", nil, Device{}, fmt.Errorf("the member log names this key %s, not %s", m.Machine, name)
	}
	if dev.Person != "" && dev.Person != m.Person {
		return "", nil, Device{}, fmt.Errorf("the member log names this key %s's, not %s's", m.Person, dev.Person)
	}
	return m.Machine, slices.Clone(m.Groups), dev, nil
}

// EnrolByLog is an enrolment by a join or redeem entry (orglog OpJoin,
// OpRedeem) the invite's or the code's one-shot key signed over this
// request's key: the issuer appends it on its head (a stale one refused
// with the newer entries, People.tla Stale) and certifies the key by the
// log's name, person and groups. Asked again for an entry on its chain
// (a lost answer), it certifies the key again.
func (i *Issuer) EnrolByLog(req EnrolRequest, now time.Time) ([]byte, LogAnswer, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	refusal := Entry{Time: now}
	e, err := orglog.Parse(req.Entry)
	if err != nil {
		return nil, LogAnswer{}, i.refuse(refusal, "the join entry: "+err.Error())
	}
	if e.Op != orglog.OpJoin && e.Op != orglog.OpRedeem {
		return nil, LogAnswer{}, i.refuse(refusal, "an enrolment's entry is a join or a redeem, not "+e.Op)
	}
	var j orglog.Join
	if err := json.Unmarshal(e.Body, &j); err != nil {
		return nil, LogAnswer{}, i.refuse(refusal, "the join entry: "+err.Error())
	}
	refusal.Name = j.Machine
	cr, err := parseCSR(req.CSR)
	if err != nil {
		return nil, LogAnswer{}, i.refuse(refusal, "CSR: "+err.Error())
	}
	pub := cr.PublicKey.(ed25519.PublicKey)
	if k, err := orglog.EncodeKey(pub); err != nil || k != j.Key { // the relay cannot attach another key to the entry
		return nil, LogAnswer{}, i.refuse(refusal, "the entry is for another key than the request's")
	}
	if n := i.names[j.Machine]; n != nil && n.revoked { // Enrol.tla reissue-revoked; refused before the append, so the code stays unspent (lane ADMINANY2)
		return nil, LogAnswer{}, i.refuse(refusal, j.Machine+" was revoked and is never certified again: a machine joins again under a new name")
	}
	a, err := i.appendLog(req.Entry, now)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			_ = i.refuse(refusal, err.Error())
		}
		return nil, a, err
	}
	var dev Device
	key, _ := orglog.KeyID(pub)
	if m, _ := i.mlog.log.State().Admits(key); m.Person != OwnerPerson(i.orgID) { // a person's device names the person; the owner's servers none, as a token's
		dev.Person = m.Person
	}
	// The stated relay machine id, as for a token naming none (a login
	// bundle's): bound when the move policy admits it (the issuer's
	// account machine of that name), else none (Join.tla Issue).
	der, err := i.issue(ActIssued, j.Machine, nil, i.enrolMachineID(&tokenRec{name: j.Machine}, req.MachineID), dev, pub, "", "", now)
	return der, a, err
}

// joinEntry is the machine name of a join entry over pub signed by an
// unused invite of person; why is the refusal otherwise. Callers hold
// mu.
func (i *Issuer) joinEntry(line []byte, pub crypto.PublicKey, person string) (name, why string) {
	e, err := orglog.Parse(line)
	if err != nil {
		return "", "the join entry: " + err.Error()
	}
	var j orglog.Join
	if e.Op != orglog.OpJoin || json.Unmarshal(e.Body, &j) != nil {
		return "", "the entry is not a join"
	}
	if k, err := orglog.EncodeKey(pub); err != nil || k != j.Key {
		return "", "the join entry is for another key than the request's"
	}
	switch op, p, used, ok := i.mlog.log.State().OneShot(e.By); {
	case !ok || op != orglog.OpInvite:
		return "", "the join is signed by no invite of the organisation's member log"
	case p != person:
		return "", fmt.Sprintf("the invite is for %s, not %s", p, person)
	case used:
		return "", "the invite was redeemed already"
	}
	return j.Machine, ""
}

// OwnerPerson is the person the member log names for the owner's own
// machines (nfltr org init's servers and its own machine): an address in
// the organisation's domain. Their leaves name no person, as a token's
// did; every other person's device's leaf names its person.
func OwnerPerson(orgID string) string { return "owner@" + orgid.Domain(orgID) }

// MemberLogGenesis is a new organisation's first member-log entry, the
// root's: it names the root, the two recovery keys (either one rotates)
// and the organisation's name constraint (orgid.Domain of orgID). The
// log's id is its entry id (orglog: an invite and a code carry it).
func MemberLogGenesis(root crypto.Signer, orgID, name string, recovery [2]crypto.PublicKey, now time.Time) ([]byte, error) {
	r, err := orglog.EncodeKey(root.Public())
	if err != nil {
		return nil, err
	}
	var rec []string
	for _, k := range recovery {
		e, err := orglog.EncodeKey(k)
		if err != nil {
			return nil, err
		}
		rec = append(rec, e)
	}
	body, err := orglog.Body(orglog.Genesis{Name: name, Root: r, Recovery: rec, Domains: []string{orgid.Domain(orgID)}})
	if err != nil {
		return nil, err
	}
	return orglog.Sign(root, orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: now.UTC().Format(time.RFC3339), Body: body})
}

// SignLogEntry is op over body signed by s on the head (prev, n) of the
// log whose id is org: the entry the issuer appends only on that head.
func SignLogEntry(s crypto.Signer, org, prev string, n uint64, op string, body any, now time.Time) ([]byte, error) {
	b, err := orglog.Body(body)
	if err != nil {
		return nil, err
	}
	return orglog.Sign(s, orglog.Entry{V: 1, Org: org, N: n + 1, Prev: prev, Op: op, At: now.UTC().Format(time.RFC3339), Body: b})
}
