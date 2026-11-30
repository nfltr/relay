// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// TestChain: an entry on a wrong prev or n, after a gap, or in other bytes
// (the same JSON re-encoded) is refused.
func TestChain(t *testing.T) {
	add := func(t *testing.T) MachineAdd {
		return MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"}
	}
	t.Run("wrong prev", func(t *testing.T) {
		f := newOrg(t)
		_, n := f.log.Head()
		line := f.on(f.log.org, n, kRoot, OpMachineAdd, add(t))
		if err := f.log.Append(line, t0); !errors.Is(err, ErrStale) {
			t.Fatalf("append: %v", err)
		}
		f.log.Merge(line)
		if admits(f, kAna2) {
			t.Fatal("an entry on a wrong prev admits")
		}
	})
	t.Run("wrong n", func(t *testing.T) {
		f := newOrg(t)
		h, n := f.log.Head()
		line := f.on(h, n+1, kRoot, OpMachineAdd, add(t))
		if err := f.log.Append(line, t0); !errors.Is(err, ErrStale) {
			t.Fatalf("append: %v", err)
		}
		f.log.Merge(line)
		if admits(f, kAna2) {
			t.Fatal("an entry at a wrong n admits")
		}
	})
	t.Run("gap", func(t *testing.T) {
		f := newOrg(t)
		g := newOrg(t)
		mid := g.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
		last := g.must(kRoot, OpMachineAdd, add(t))
		f.log.Merge(last)
		if admits(f, kAna2) {
			t.Fatal("an entry after a gap admits")
		}
		f.log.Merge(mid) // the gap filled: now it does
		if !admits(f, kAna2) {
			t.Fatal("the filled chain does not admit")
		}
	})
	t.Run("re-encoded", func(t *testing.T) {
		f := newOrg(t)
		line := f.sign(kRoot, OpMachineAdd, add(t))
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatal(err)
		}
		sorted, _ := json.Marshal(m) // the same JSON, keys sorted
		var spaced bytes.Buffer
		json.Indent(&spaced, line, "", " ")
		escaped := bytes.Replace(line, []byte(`"ana-2"`), []byte("\"ana\\u002d2\""), 1)
		if bytes.Equal(escaped, line) {
			t.Fatal("setup: no escape")
		}
		h, n := f.log.Head()
		reordered := bytes.Replace(line, fmt.Appendf(nil, `"org":%q,"n":%d`, f.log.org, n+1), fmt.Appendf(nil, `"n":%d,"org":%q`, n+1, f.log.org), 1)
		if bytes.Equal(reordered, line) || h == "" {
			t.Fatal("setup: not reordered")
		}
		for name, b := range map[string][]byte{"sorted": sorted, "spaced": spaced.Bytes(), "escaped": escaped, "reordered": reordered} {
			if _, err := Parse(b); !errors.Is(err, ErrEntry) {
				t.Errorf("%s: %v, want ErrEntry", name, err)
			}
			if err := f.log.Append(b, t0); err == nil {
				t.Errorf("%s: taken", name)
			}
		}
		if err := f.log.Append(line, t0); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		f := newOrg(t)
		line := f.sign(kRoot, OpMachineAdd, add(t))
		other := f.sign(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "ana-2", Person: "ana@example.com"})
		e, _ := Parse(line)
		o, _ := Parse(other)
		forged := bytes.Replace(line, []byte(e.Sig), []byte(o.Sig), 1)
		if err := f.log.Append(forged, t0); err == nil {
			t.Fatal("an entry under another entry's signature was taken")
		}
	})
}

// TestRevokedForkRefused: a stolen admin key's entry on a fork behind its
// undelegation is refused once the undelegation is seen, on any branch;
// its entries in the undelegation's own prefix stay (MemberLog.tla
// RevokedDelegateRefused, mutants undelegate-ignored and
// revoke-not-retroactive).
func TestRevokedForkRefused(t *testing.T) {
	f := newOrg(t)
	before := f.must(kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
	h, n := f.log.Head()
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.refused(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // on the head too
	fork := f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "evil-1", Person: "ana@example.com", Groups: []string{"ops"}})
	f.log.Merge(fork)
	if f.log.Valid(id(t, fork)) || admits(f, kNew) {
		t.Fatal("the revoked admin's fork is taken")
	}
	if !f.log.Valid(id(t, before)) || !admits(f, kAna2) {
		t.Fatal("the admin's entry before its undelegation is refused")
	}
	// The same fork at a verifier that saw it first: refused once the
	// undelegation arrives.
	g := New(f.log.org)
	lines := f.log.Lines()
	g.Merge(slices.DeleteFunc(slices.Clone(lines), func(l []byte) bool { e, _ := Parse(l); return e.Op == OpUndelegate })...)
	if _, ok := g.State().Admits(kid(t, kNew)); !ok {
		t.Fatal("setup: the fork does not admit before the undelegation")
	}
	g.Merge(lines...)
	if _, ok := g.State().Admits(kid(t, kNew)); ok {
		t.Fatal("the fork admits after the undelegation arrived")
	}
}

// TestOldRootForkRefused: the old root's entry on a fork behind the
// rotate is refused (MemberLog.tla RevokedRootRefused).
func TestOldRootForkRefused(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kRec2, OpRotate, Rotate{Root: enc(t, kRoot2)})
	fork := f.on(h, n, kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "evil-1", Person: "ana@example.com"})
	f.log.Merge(fork)
	if f.log.Valid(id(t, fork)) || admits(f, kNew) {
		t.Fatal("the old root's fork behind the rotate is taken")
	}
}

// TestForkChoice: on one prev the root's entry beats an admin's, then the
// lower entry id; additions only from the chosen chain.
func TestForkChoice(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	byAdmin := f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "new-1", Person: "ana@example.com"})
	byRoot := f.on(h, n, kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
	f.log.Merge(byAdmin, byRoot)
	if hd, _ := f.log.Head(); hd != id(t, byRoot) || admits(f, kNew) || !admits(f, kAna2) {
		t.Fatal("the root's sibling does not win, or the loser admits")
	}
	g := newOrg(t)
	a := g.on(h, n, kAdmin, OpPersonAdd, PersonAdd{Email: "a@example.com"})
	b := g.on(h, n, kAdmin, OpPersonAdd, PersonAdd{Email: "b@example.com"})
	g.log.Merge(a, b)
	low := min(id(t, a), id(t, b))
	if hd, _ := g.log.Head(); hd != low {
		t.Fatal("of two admin siblings the lower id does not win")
	}
}

// TestConverge: verifiers that received the same entries, forks and
// revocations included, in any order, hold the same state and head
// (MemberLog.tla Converge, mutant first-seen).
func TestConverge(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	extra := [][]byte{
		f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "evil-1", Person: "bob@example.com"}),
		f.on(h, n, kAna, OpMachineRemove, MachineRemove{Key: kid(t, kBob)}), // denied: another person's
		f.on(h, n, kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}),
		f.on(h, n, kBob, OpMachineRemove, MachineRemove{Key: kid(t, kBob)}),
	}
	all := append(f.log.Lines(), extra...)
	ref := New(f.log.org)
	ref.Merge(all...)
	want, wantN := ref.Head()
	wantState := ref.State()
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 50 {
		perm := slices.Clone(all)
		r.Shuffle(len(perm), func(a, b int) { perm[a], perm[b] = perm[b], perm[a] })
		v := New(f.log.org)
		for _, l := range perm { // one at a time, as a verifier receives them
			v.Merge(l)
			v.Head()
		}
		if hd, hn := v.Head(); hd != want || hn != wantN {
			t.Fatalf("order %d: head %d %s, want %d %s", i, hn, short(hd), wantN, short(want))
		}
		if got := v.State(); !sameState(got, wantState) {
			t.Fatalf("order %d: another state", i)
		}
	}
}

func sameState(a, b *State) bool {
	ja, _ := json.Marshal([]any{a.Root, a.Persons, a.Machines, a.Admins, a.Removed, a.Undelegated, a.RemovedPersons})
	jb, _ := json.Marshal([]any{b.Root, b.Persons, b.Machines, b.Admins, b.Removed, b.Undelegated, b.RemovedPersons})
	return bytes.Equal(ja, jb)
}

// TestRemovalFromAnyBranch: a valid removal on a losing branch still
// denies (MemberLog.tla W_RemovedOffChain, mutant rm-in-copy-only); a
// removed key or person never comes back.
func TestRemovalFromAnyBranch(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // the root's: the winner
	loser := f.on(h, n, kAdmin, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})
	f.log.Merge(loser)
	if hd, _ := f.log.Head(); hd == id(t, loser) {
		t.Fatal("setup: the removal won")
	}
	if admits(f, kAna) {
		t.Fatal("a removal off the chosen chain does not deny")
	}
	f.refused(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna), Machine: "ana-9", Person: "ana@example.com"})
}

// TestPersonRemovalFromAnyBranch: the same for a person: a removal off the
// chosen chain ends their machines; a removed person never comes back.
func TestPersonRemovalFromAnyBranch(t *testing.T) {
	g := newOrg(t)
	h, n := g.log.Head()
	g.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	g.log.Merge(g.on(h, n, kAdmin, OpPersonRemove, PersonRemove{Email: "bob@example.com"}))
	if admits(g, kBob) {
		t.Fatal("a person removal off the chosen chain does not deny")
	}
	g.must(kRoot, OpPersonRemove, PersonRemove{Email: "ana@example.com"})
	g.refused(kRoot, OpPersonAdd, PersonAdd{Email: "ana@example.com"})
	g.refused(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
}

// TestUnknownOrgRefused: an entry of another organisation is refused at
// Merge.
func TestUnknownOrgRefused(t *testing.T) {
	f := newOrg(t)
	g := New(ZeroID[:63] + "1")
	if err := g.Merge(f.log.Lines()...); !errors.Is(err, ErrOrg) {
		t.Fatalf("merge: %v", err)
	}
}
