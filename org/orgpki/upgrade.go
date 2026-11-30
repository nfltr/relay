// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// An organisation made before the member log (lane RH3) moves to one in a
// single root-signed batch (lane RH6; owner decision 2026-11-30, nfltr
// docs/decisions/root-held-membership-2026-11-28.md section 15): the
// root's genesis, the owner and every person of a live machine, and a
// machine-add of every live name of the issuer's roster with the key of
// its newest leaf. nfltr org init --upgrade signs it on the root's machine.

import (
	"cmp"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// RosterMachine is a live name of the issuer's roster: not revoked, its
// newest leaf unexpired. Key is that leaf's key (orglog.EncodeKey), ""
// when an issuer before lane RH6 signed it (it recorded no key): the
// machine renews within MachineLife, and its renewal records one.
type RosterMachine struct {
	Machine string
	Person  string // the leaf's person; "" for none (a token's: the owner's)
	Groups  []string
	Key     string
}

// Roster is the issuer's live names at now, by name.
func (i *Issuer) Roster(now time.Time) []RosterMachine {
	i.mu.Lock()
	defer i.mu.Unlock()
	var r []RosterMachine
	for name, n := range i.names {
		if n.revoked || len(n.serials) == 0 {
			continue
		}
		c := i.certs[n.serials[len(n.serials)-1]]
		if c == nil || !now.Before(c.notAfter) {
			continue
		}
		r = append(r, RosterMachine{Machine: name, Person: n.dev.Person, Groups: slices.Clone(n.groups), Key: c.pub})
	}
	slices.SortFunc(r, func(a, b RosterMachine) int { return strings.Compare(a.Machine, b.Machine) })
	return r
}

// RosterLog is the member log of roster's organisation orgID, every line
// signed by root on the one before: genesis (name, recovery), the owner
// (OwnerPerson) and every other person of a roster machine as persons,
// then each machine with its key, person (the owner's when its leaf names
// none) and groups. It refuses a roster with a key unknown, naming the
// machines.
func RosterLog(root crypto.Signer, orgID, name string, recovery [2]crypto.PublicKey, roster []RosterMachine, now time.Time) ([][]byte, error) {
	var unknown []string
	for _, m := range roster {
		if m.Key == "" {
			unknown = append(unknown, m.Machine)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrKeyUnknown, strings.Join(unknown, ", "))
	}
	g, err := MemberLogGenesis(root, orgID, name, recovery, now)
	if err != nil {
		return nil, err
	}
	l, err := PinMemberLog(root.Public(), [][]byte{g})
	if err != nil {
		return nil, err
	}
	org := LogID(l)
	lines := [][]byte{g}
	add := func(op string, body any) error {
		prev, n := l.Head()
		line, err := SignLogEntry(root, org, prev, n, op, body, now)
		if err == nil {
			err = l.Append(line, now)
		}
		lines = append(lines, line)
		return err
	}
	owner := OwnerPerson(orgID)
	persons := []string{owner}
	for _, m := range roster {
		if m.Person != "" && !slices.Contains(persons, m.Person) {
			persons = append(persons, m.Person)
		}
	}
	for _, p := range persons {
		if err := add(orglog.OpPersonAdd, orglog.PersonAdd{Email: p}); err != nil {
			return nil, err
		}
	}
	for _, m := range roster {
		if err := add(orglog.OpMachineAdd, orglog.MachineAdd{Key: m.Key, Machine: m.Machine, Person: cmp.Or(m.Person, owner), Groups: m.Groups}); err != nil {
			return nil, fmt.Errorf("%s: %w", m.Machine, err)
		}
	}
	return lines, nil
}

// ErrKeyUnknown: a live machine's newest leaf records no key (an issuer
// before lane RH6 signed it); it renews within MachineLife.
var ErrKeyUnknown = errors.New("the issuer knows no key of these machines yet (their certificates are older than this nfltr's issuer; each renews within " + MachineLife.String() + " while it runs)")
