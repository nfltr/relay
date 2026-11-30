// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"testing"
)

// TestAuthority: every row of the design's "Operations and who may sign
// them", one case it takes and one it refuses (MemberLog.tla Authorised).
func TestAuthority(t *testing.T) {
	type row struct {
		name  string
		setup func(f *fx)
		by    crypto.Signer
		op    string
		body  func(t *testing.T) any
		ok    bool
	}
	invite := func(f *fx) {
		f.must(kAdmin, OpInvite, Invite{Key: enc(f.t, kInv), Email: "cy@example.com", Expires: exp})
	}
	code := func(f *fx) {
		f.must(kAna, OpCode, Code{Key: enc(f.t, kCode), Person: "ana@example.com", Groups: []string{"web"}, Expires: exp})
	}
	join := func(t *testing.T) any { return Join{Key: enc(t, kNew), Machine: "new-1"} }
	rows := []row{
		{"rotate by a recovery key", nil, kRec2, OpRotate, func(t *testing.T) any { return Rotate{Root: enc(t, kRoot2)} }, true},
		{"rotate by the root", nil, kRoot, OpRotate, func(t *testing.T) any { return Rotate{Root: enc(t, kRoot2)} }, false},
		{"delegate by the root", nil, kRoot, OpDelegate, func(t *testing.T) any {
			return Delegate{Key: enc(t, kAna), Person: "ana@example.com", Machine: "ana-1"}
		}, true},
		// PEOPLE: an admin never delegates (MemberLog.tla mutant admin-delegates).
		{"delegate by an admin", nil, kAdmin, OpDelegate, func(t *testing.T) any {
			return Delegate{Key: enc(t, kAna), Person: "ana@example.com", Machine: "ana-1"}
		}, false},
		{"undelegate by the root", nil, kRoot, OpUndelegate, func(t *testing.T) any { return Undelegate{Key: kid(t, kAdmin)} }, true},
		{"undelegate by an admin", nil, kAdmin, OpUndelegate, func(t *testing.T) any { return Undelegate{Key: kid(t, kAdmin)} }, false},
		{"person-add by an admin", nil, kAdmin, OpPersonAdd, func(t *testing.T) any { return PersonAdd{Email: "cy@example.com"} }, true},
		{"person-add by a machine", nil, kAna, OpPersonAdd, func(t *testing.T) any { return PersonAdd{Email: "cy@example.com"} }, false},
		{"person-remove by an admin, a member", nil, kAdmin, OpPersonRemove, func(t *testing.T) any { return PersonRemove{Email: "bob@example.com"} }, true},
		{"person-remove by an admin, an admin", func(f *fx) {
			f.must(kRoot, OpDelegate, Delegate{Key: enc(f.t, kAna), Person: "ana@example.com", Machine: "ana-1"})
		}, kAdmin, OpPersonRemove, func(t *testing.T) any { return PersonRemove{Email: "ana@example.com"} }, false},
		{"person-remove by a machine", nil, kBob, OpPersonRemove, func(t *testing.T) any { return PersonRemove{Email: "bob@example.com"} }, false},
		{"machine-add by an admin", nil, kAdmin, OpMachineAdd, func(t *testing.T) any {
			return MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com", Groups: []string{"web"}}
		}, true},
		{"machine-add by a machine", nil, kAna, OpMachineAdd, func(t *testing.T) any {
			return MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com", Groups: []string{"web"}}
		}, false},
		{"machine-remove by a machine of the same person", func(f *fx) {
			f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(f.t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
		}, kAna2, OpMachineRemove, func(t *testing.T) any { return MachineRemove{Key: kid(t, kAna)} }, true},
		{"machine-remove by another person's machine", nil, kBob, OpMachineRemove, func(t *testing.T) any { return MachineRemove{Key: kid(t, kAna)} }, false},
		{"machine-move by the root", nil, kRoot, OpMachineMove, func(t *testing.T) any { return MachineMove{Key: kid(t, kAna), Groups: []string{"db"}} }, true},
		// ONEGROUP: groups are the owner's.
		{"machine-move by an admin", nil, kAdmin, OpMachineMove, func(t *testing.T) any { return MachineMove{Key: kid(t, kAna), Groups: []string{"db"}} }, false},
		{"invite by an admin", nil, kAdmin, OpInvite, func(t *testing.T) any { return Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: exp} }, true},
		{"invite by a machine", nil, kAna, OpInvite, func(t *testing.T) any { return Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: exp} }, false},
		{"join by the invite key", invite, kInv, OpJoin, join, true},
		{"join twice", func(f *fx) { invite(f); f.must(kInv, OpJoin, Join{Key: enc(f.t, kAna2), Machine: "cy-1"}) }, kInv, OpJoin, join, false},
		{"join by a code key", code, kCode, OpJoin, join, false},
		{"code by a machine of the person, its groups", nil, kAna, OpCode, func(t *testing.T) any {
			return Code{Key: enc(t, kCode), Person: "ana@example.com", Groups: []string{"web"}, Expires: exp}
		}, true},
		{"code by a machine of the person, other groups", nil, kAna, OpCode, func(t *testing.T) any {
			return Code{Key: enc(t, kCode), Person: "ana@example.com", Groups: []string{"db"}, Expires: exp}
		}, false},
		{"code by a machine for another person", nil, kAna, OpCode, func(t *testing.T) any {
			return Code{Key: enc(t, kCode), Person: "bob@example.com", Expires: exp}
		}, false},
		{"redeem by the code key", code, kCode, OpRedeem, join, true},
		{"redeem twice", func(f *fx) { code(f); f.must(kCode, OpRedeem, Join{Key: enc(f.t, kAna2), Machine: "ana-2"}) }, kCode, OpRedeem, join, false},
		{"approvers by the root", nil, kRoot, OpApprovers, func(t *testing.T) any {
			return Approvers{Service: "pg", Place: "db", Persons: []string{"ana@example.com"}}
		}, true},
		{"approvers by an admin", nil, kAdmin, OpApprovers, func(t *testing.T) any {
			return Approvers{Service: "pg", Place: "db", Persons: []string{"ana@example.com"}}
		}, false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newOrg(t)
			if r.setup != nil {
				r.setup(f)
			}
			if r.ok {
				f.must(r.by, r.op, r.body(t))
			} else {
				f.refused(r.by, r.op, r.body(t))
			}
		})
	}
}

// TestGenesisSelfSigned: genesis is its root's; one signed by another key
// is no log (the org id pins genesis, and its root must sign it).
func TestGenesisSelfSigned(t *testing.T) {
	g := genesisOnly(t)
	if h, n := g.log.Head(); n != 1 || h != g.log.org {
		t.Fatalf("head %d %s, want genesis", n, h)
	}
	body, _ := Body(Genesis{Name: "example", Root: enc(t, kRoot), Recovery: []string{enc(t, kRec1), enc(t, kRec2)}})
	line, err := Sign(kIss, Entry{V: 1, N: 1, Prev: ZeroID, Op: OpGenesis, At: at, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	l := New(id(t, line))
	if err := l.Merge(line); err != nil {
		t.Fatal(err)
	}
	if h, _ := l.Head(); h != "" {
		t.Fatal("a genesis its root did not sign was taken")
	}
}

// TestJoinAddsTheInvitesPerson: the join's machine is the invite's
// person's, in no group; the redeem's the code's person's, in its groups.
func TestJoinAddsTheInvitesPerson(t *testing.T) {
	f := newOrg(t)
	f.must(kAdmin, OpInvite, Invite{Key: enc(t, kInv), Email: "cy@example.com", Guest: true, Expires: exp})
	f.must(kInv, OpJoin, Join{Key: enc(t, kNew), Machine: "cy-1"})
	st := f.log.State()
	m, ok := st.Admits(kid(t, kNew))
	if !ok || m.Person != "cy@example.com" || len(m.Groups) != 0 || !st.Persons["cy@example.com"].Guest {
		t.Fatalf("join: %+v %v %+v", m, ok, st.Persons["cy@example.com"])
	}
	f.must(kAna, OpCode, Code{Key: enc(t, kCode), Person: "ana@example.com", Groups: []string{"web"}, Expires: exp})
	f.must(kCode, OpRedeem, Join{Key: enc(t, kAna2), Machine: "ana-2"})
	if m, ok := f.log.State().Admits(kid(t, kAna2)); !ok || m.Person != "ana@example.com" || len(m.Groups) != 1 || m.Groups[0] != "web" {
		t.Fatalf("redeem: %+v %v", m, ok)
	}
}

// TestRedeemAfterExpiry: the sequencer refuses a join or redeem at or past
// its key's expiry (MemberLog.tla mutant redeem-after-expiry); before it,
// takes it. The check is Append's, by the now it is given.
func TestRedeemAfterExpiry(t *testing.T) {
	f := newOrg(t)
	f.must(kAna, OpCode, Code{Key: enc(t, kCode), Person: "ana@example.com", Groups: []string{"web"}, Expires: exp})
	line := f.sign(kCode, OpRedeem, Join{Key: enc(t, kAna2), Machine: "ana-2"})
	late := t0.Add(7 * 24 * 3600 * 1e9)
	if err := f.log.Append(line, late); err == nil {
		t.Fatal("a redeem at its expiry was taken")
	}
	if err := f.log.Append(line, late.Add(-1)); err != nil {
		t.Fatal(err)
	}
}

// TestRotate: after a rotate the new root signs and the old root is a
// revoked signer (MemberLog.tla mutant old-root-signs); admins stay.
func TestRotate(t *testing.T) {
	f := newOrg(t)
	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	f.refused(kRoot, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: []string{"db"}})
	f.must(kRoot2, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: []string{"db"}})
	f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	if st := f.log.State(); st.Root != kid(t, kRoot2) || !st.Removed[kid(t, kRoot)] {
		t.Fatalf("root %s, removed %v", short(st.Root), st.Removed)
	}
}

// TestIssuerMember: the issuer's key signs no entry; a machine add it
// signed is refused on the head and admits nothing as a fork
// (MemberLog.tla and rootheld.pv mutant issuer-member).
func TestIssuerMember(t *testing.T) {
	f := newOrg(t)
	add := MachineAdd{Key: enc(t, kNew), Machine: "evil-1", Person: "ana@example.com", Groups: []string{"ops"}}
	f.refused(kIss, OpMachineAdd, add)
	if err := f.log.Merge(f.sign(kIss, OpMachineAdd, add)); err != nil {
		t.Fatal(err)
	}
	if admits(f, kNew) {
		t.Fatal("the issuer's machine add admits")
	}
}

// TestUndelegateKeepsTheMachine: an undelegated admin's machine stays a
// member; its key signs no entry more (a revoked signer, MemberLog.tla's
// NotRevoked, its own machine's removal included) and is never delegated
// again. Found by TraceMemberLog.tla, whose Undelegate revokes only the
// signer.
func TestUndelegateKeepsTheMachine(t *testing.T) {
	f := newOrg(t)
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	if !admits(f, kAdmin) {
		t.Fatal("the undelegated admin's machine is no longer admitted")
	}
	f.refused(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	f.refused(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin), Person: "ad@example.com", Machine: "ad-1"})
	f.refused(kAdmin, OpMachineRemove, MachineRemove{Key: kid(t, kAdmin)})
}

// TestMachineNameUnique: a machine name is one live machine's (machine:
// rules name it); a removed machine's name may be taken again.
func TestMachineNameUnique(t *testing.T) {
	f := newOrg(t)
	f.refused(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "ana-1", Person: "ana@example.com"})
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "ana-1", Person: "ana@example.com"})
}

// TestRecoveryKeys: genesis names exactly two recovery keys apart from the
// root; a rotate to a key the log has seen, or to a recovery key, is
// refused.
func TestRecoveryKeys(t *testing.T) {
	for name, rec := range map[string][]string{
		"one":     {enc(t, kRec1)},
		"twice":   {enc(t, kRec1), enc(t, kRec1)},
		"rootrec": {enc(t, kRoot), enc(t, kRec1)},
	} {
		body, _ := Body(Genesis{Name: "example", Root: enc(t, kRoot), Recovery: rec})
		line, err := Sign(kRoot, Entry{V: 1, N: 1, Prev: ZeroID, Op: OpGenesis, At: at, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		if err := New(id(t, line)).Append(line, t0); err == nil {
			t.Errorf("%s: a genesis with recovery keys %d was taken", name, len(rec))
		}
	}
	f := newOrg(t)
	f.refused(kRec1, OpRotate, Rotate{Root: enc(t, kAna)})
	f.refused(kRec1, OpRotate, Rotate{Root: enc(t, kRec2)})
}

// TestJoinTakesTheInvitesGroups: an invite may name the joining machine's
// groups (lane RH3: a sign-in rule's, signed by the root or an admin with
// the invite); a join then adds the machine in them. An invite naming none
// encodes as before (vectors unchanged).
func TestJoinTakesTheInvitesGroups(t *testing.T) {
	f := newOrg(t)
	inv, dev := key(200), key(201)
	f.must(kRoot, OpInvite, Invite{Key: enc(t, inv), Email: "dee@example.com", Expires: exp, Groups: []string{"support"}})
	f.must(inv, OpJoin, Join{Key: enc(t, dev), Machine: "dee-1"})
	if m, ok := f.log.State().Admits(kid(t, dev)); !ok || len(m.Groups) != 1 || m.Groups[0] != "support" {
		t.Fatalf("join: %+v %v", m, ok)
	}
	b, err := Body(Invite{Key: "k", Email: "e", Expires: exp})
	if err != nil || bytes.Contains(b, []byte("groups")) {
		t.Fatalf("an invite of no groups encodes %s (%v)", b, err)
	}
}
