// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	// ErrStale: Append on another head than the log's (the sequencer's
	// compare-and-set; the signer catches up and re-signs).
	ErrStale = errors.New("orglog: not on the log's head")
	// ErrExpired: a join or redeem past its key's expiry (Append only).
	ErrExpired = errors.New("orglog: the one-shot key expired")
	// ErrOrg: an entry of another organisation.
	ErrOrg = errors.New("orglog: another organisation's entry")
)

// Log is one holder's copy: every well-formed entry it received, on any
// branch, in any order. What it admits is a function of that set alone
// (MemberLog.tla Converge): the valid entries, the chain the fork choice
// picks from them, and the removals of every branch.
type Log struct {
	org      string
	entries  map[string]*Entry
	verified map[string]bool
	res      *result
	scratch  bool // Append's trial copy: not traced
}

type result struct {
	chain []*Entry
	state *State
	valid map[string]bool
}

// New is an empty log of the organisation whose genesis id is org (an
// invite and an add code carry it: the log is pinned by it, never by
// what a relay serves).
func New(org string) *Log {
	return &Log{org: org, entries: map[string]*Entry{}, verified: map[string]bool{}}
}

// Merge adds entries in any order. A line that does not parse, or is
// another organisation's, is refused (the others are added); an entry
// that is not valid is held and admits nothing (its prefix may come
// later).
func (l *Log) Merge(lines ...[]byte) error {
	var errs []error
	for _, line := range lines {
		e, err := Parse(line)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if e.Org != l.org && !(e.Op == OpGenesis && e.id == l.org) {
			errs = append(errs, fmt.Errorf("%w: entry %d is %q's", ErrOrg, e.N, e.Org))
			continue
		}
		if _, ok := l.entries[e.id]; !ok {
			l.entries[e.id] = e
			l.res = nil
			if !l.scratch {
				trace(l, "merge", e)
			}
		}
	}
	return errors.Join(errs...)
}

// Append is the sequencer's step (the issuer's compare-and-set): line
// must extend the head, be valid there, and a join or redeem must come
// before its key's expiry by now. A stale entry is refused with
// ErrStale and the head; nothing changes on an error.
func (l *Log) Append(line []byte, now time.Time) error {
	e, err := Parse(line)
	if err != nil {
		return err
	}
	head, n := l.Head()
	if head == "" {
		head = ZeroID
	}
	if e.Prev != head || e.N != n+1 {
		return fmt.Errorf("%w: the head is %d %s", ErrStale, n, head)
	}
	if e.Op == OpJoin || e.Op == OpRedeem {
		if o := l.result().state.oneShots[e.By]; o != nil && !now.Before(o.expires) {
			return fmt.Errorf("%w: at %s", ErrExpired, o.expires.Format(time.RFC3339))
		}
	}
	c := l.copyLog()
	if err := c.Merge(line); err != nil {
		return err
	}
	if h, _ := c.Head(); h != e.id {
		return fmt.Errorf("%w: entry %d is not valid on the head: %v", ErrAuthority, e.N, c.why(e))
	}
	*l = *c
	l.scratch = false
	trace(l, "append", e)
	return nil
}

func (l *Log) copyLog() *Log {
	c := New(l.org)
	c.scratch = true
	for k, v := range l.entries {
		c.entries[k] = v
	}
	for k, v := range l.verified {
		c.verified[k] = v
	}
	return c
}

// why is the reason e is not valid on its parent's state.
func (l *Log) why(e *Entry) error {
	st, parent, n := newState(), "", uint64(0)
	for _, c := range l.result().chain {
		if c.id == e.Prev {
			st, parent, n = l.stateAt(c), c.id, c.N
			break
		}
	}
	_, err := st.apply(e, parent, n, l.verified)
	if err == nil {
		err = errors.New("a revoked signer, outside its revocation's prefix")
	}
	return err
}

// stateAt is the state after chain entry c.
func (l *Log) stateAt(c *Entry) *State {
	st, parent, n := newState(), "", uint64(0)
	for _, e := range l.result().chain {
		if _, err := st.apply(e, parent, n, l.verified); err != nil {
			panic("orglog: chain entry invalid: " + err.Error())
		}
		parent, n = e.id, e.N
		if e == c {
			break
		}
	}
	return st
}

// Head is the id and n of the chosen chain's last entry ("" and 0 for a
// log without its genesis).
func (l *Log) Head() (string, uint64) {
	ch := l.result().chain
	if len(ch) == 0 {
		return "", 0
	}
	h := ch[len(ch)-1]
	return h.id, h.N
}

// Chain is the chosen chain's lines, genesis first.
func (l *Log) Chain() [][]byte {
	var out [][]byte
	for _, e := range l.result().chain {
		out = append(out, e.Line())
	}
	return out
}

// Lines is every entry held, by n then id (a holder sends them all: an
// off-chain removal denies at every verifier).
func (l *Log) Lines() [][]byte {
	var out [][]byte
	for _, e := range l.sorted() {
		out = append(out, e.Line())
	}
	return out
}

// Valid reports whether the entry with id is valid in this log.
func (l *Log) Valid(id string) bool { return l.result().valid[id] }

// State is what the log admits (a copy).
func (l *Log) State() *State { return l.result().state.clone() }

// Org is the genesis id the log is pinned by (New).
func (l *Log) Org() string { return l.org }

func (l *Log) sorted() []*Entry {
	es := make([]*Entry, 0, len(l.entries))
	for _, e := range l.entries {
		es = append(es, e)
	}
	slices.SortFunc(es, func(a, b *Entry) int {
		if a.N != b.N {
			if a.N < b.N {
				return -1
			}
			return 1
		}
		return compare(a.id, b.id)
	})
	return es
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// result computes, from the entries held:
//  1. each entry's validity on its own branch, ignoring the other
//     branches, and the revocations those entries make (undelegate,
//     rotate, a removal by the root or an admin);
//  2. validity again, now refusing an entry of a revoked signer unless it
//     lies in the prefix of each revocation of it (MemberLog.tla
//     NotRevoked: a stolen key's fork behind its undelegation is refused);
//  3. the chain: from genesis, at each entry its valid child the root or
//     a recovery key signed, else the lowest id (Tailnet Lock's order);
//  4. the state: the chain's, less every valid removal on any branch.
func (l *Log) result() *result {
	if l.res != nil {
		return l.res
	}
	children := map[string][]*Entry{}
	for _, e := range l.sorted() {
		children[e.Prev] = append(children[e.Prev], e)
	}
	var genesis *Entry
	for _, e := range children[ZeroID] {
		if e.id == l.org {
			genesis = e
		}
	}
	res := &result{state: newState(), valid: map[string]bool{}}
	l.res = res
	if genesis == nil {
		return res
	}
	revoked := map[string][]string{} // signer -> the revocations' ids
	walk := func(final bool) map[string]*State {
		valid := map[string]*State{} // id -> the state after it
		var visit func(e *Entry, st *State, parent string, n uint64)
		visit = func(e *Entry, st *State, parent string, n uint64) {
			revs, err := st.apply(e, parent, n, l.verified)
			if err != nil || final && !l.inPrefixOfAll(e, revoked[e.By]) {
				return
			}
			if !final {
				for _, r := range revs {
					revoked[r.signer] = append(revoked[r.signer], r.at)
				}
			}
			valid[e.id] = st
			kids := children[e.id]
			for i, c := range kids {
				cs := st
				if i < len(kids)-1 {
					cs = st.clone()
				}
				visit(c, cs, e.id, e.N)
			}
		}
		visit(genesis, newState(), "", 0)
		return valid
	}
	walk(false)
	// The states are per entry; walk clones only at forks, so a state
	// held for an entry with children is its last child's afterwards: the
	// chain and its state are computed again below.
	valid := walk(true)
	for id := range valid {
		res.valid[id] = true
	}
	if !res.valid[genesis.id] {
		return res
	}
	st, parent, n := newState(), "", uint64(0)
	for e := genesis; e != nil; {
		if _, err := st.apply(e, parent, n, l.verified); err != nil {
			panic("orglog: chain entry invalid: " + err.Error())
		}
		res.chain = append(res.chain, e)
		parent, n = e.id, e.N
		var best *Entry
		for _, c := range children[e.id] {
			if !res.valid[c.id] {
				continue
			}
			if best == nil || better(st, c, best) {
				best = c
			}
		}
		e = best
	}
	l.removeEverywhere(st, res)
	res.state = st
	return res
}

// removeEverywhere applies to st every valid removal held, on any branch:
// only a valid signer made them, so they can deny and never admit.
func (l *Log) removeEverywhere(st *State, res *result) {
	for _, e := range l.sorted() {
		if !res.valid[e.id] {
			continue
		}
		switch e.Op {
		case OpMachineRemove:
			var b MachineRemove
			if e.decode(&b) == nil {
				delete(st.Machines, b.Key)
				delete(st.Admins, b.Key)
				st.Removed[b.Key] = true
			}
		case OpUndelegate:
			var b Undelegate
			if e.decode(&b) == nil {
				delete(st.Admins, b.Key) // undelegated on any branch
				st.Undelegated[b.Key] = true
			}
		case OpPersonRemove:
			var b PersonRemove
			if e.decode(&b) == nil {
				delete(st.Persons, b.Email)
				st.RemovedPersons[b.Email] = true
			}
		case OpApproverKeyRemove:
			var b ApproverKeyRemove
			if e.decode(&b) == nil {
				delete(st.ApproverKeys, b.Key)
				st.Removed[b.Key] = true
			}
		}
	}
}

// better: c beats b as the next chain entry on state st.
func better(st *State, c, b *Entry) bool {
	if rc, rb := st.rootRank(c.By), st.rootRank(b.By); rc != rb {
		return rc
	}
	return c.id < b.id
}

// inPrefixOfAll: e is an ancestor of each revocation (by id).
func (l *Log) inPrefixOfAll(e *Entry, revs []string) bool {
	for _, r := range revs {
		u := l.entries[r]
		found := false
		for p := l.entries[u.Prev]; p != nil && p.N >= e.N; p = l.entries[p.Prev] {
			if p.id == e.id {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
