// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// Approver keys (nfltr docs/design/phone-approve.md "The flow", step 1;
// spec/phoneapprove Enrol, Remove): only the root enrols a person's
// P-256 passkey with its RP id and https origin, or removes it; a removal,
// also on another branch, and the person's removal drop it; the key is
// no machine, no admin, and signs no entry.

import (
	"crypto"
	"errors"
	"fmt"
	"testing"
)

func TestApproverKeyEnrolAndRemove(t *testing.T) {
	kPhone, kPhone2 := p256(40), p256(41)
	ok := func(k string) ApproverKey {
		return ApproverKey{Key: k, Person: "ana@example.com", RPID: "approve.example.com", Origin: "https://approve.example.com"}
	}
	f := newOrg(t)
	for _, tc := range []struct {
		name string
		by   string
		body func() ApproverKey
	}{
		{"by an admin", "admin", func() ApproverKey { return ok(enc(t, kPhone)) }},
		{"by the person's machine", "ana", func() ApproverKey { return ok(enc(t, kPhone)) }},
		{"an Ed25519 key", "root", func() ApproverKey { return ok(enc(t, kNew)) }},
		{"an http origin", "root", func() ApproverKey { b := ok(enc(t, kPhone)); b.Origin = "http://approve.example.com"; return b }},
		{"an origin with a path", "root", func() ApproverKey { b := ok(enc(t, kPhone)); b.Origin = "https://approve.example.com/x"; return b }},
		{"no RP id", "root", func() ApproverKey { b := ok(enc(t, kPhone)); b.RPID = ""; return b }},
		{"no such person", "root", func() ApproverKey { b := ok(enc(t, kPhone)); b.Person = "eve@example.com"; return b }},
		{"a machine's key", "root", func() ApproverKey { return ok(enc(t, kBob)) }},
	} {
		if err := f.log.Append(f.sign(map[string]crypto.Signer{"root": kRoot, "admin": kAdmin, "ana": kAna}[tc.by], OpApproverKey, tc.body()), t0); !errors.Is(err, ErrAuthority) && !errors.Is(err, ErrEntry) {
			t.Errorf("%s: %v, want a refusal", tc.name, err)
		}
	}
	f.must(kRoot, OpApproverKey, ok(enc(t, kPhone)))
	f.must(kRoot, OpApproverKey, ok(enc(t, kPhone2)))
	st := f.log.State()
	pk, has := st.ApproverKeyOf(kid(t, kPhone))
	if !has || pk.Person != "ana@example.com" || pk.Origin != "https://approve.example.com" || pk.RPID != "approve.example.com" || pk.Pub == nil {
		t.Fatalf("the enrolled key: %+v %v", pk, has)
	}
	if _, m := st.Admits(kid(t, kPhone)); m {
		t.Error("an approver key admitted as a machine")
	}
	if _, a := st.Admins[kid(t, kPhone)]; a {
		t.Error("an approver key is an admin")
	}
	if err := f.log.Append(f.sign(kPhone, OpPersonAdd, PersonAdd{Email: "x@example.com"}), t0); err == nil {
		t.Error("an approver key signed a log entry")
	}
	if err := f.log.Append(f.sign(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kPhone), Machine: "phone", Person: "ana@example.com"}), t0); err == nil {
		t.Error("an approver key added again as a machine")
	}
	if err := f.log.Append(f.sign(kAdmin, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhone)}), t0); !errors.Is(err, ErrAuthority) {
		t.Errorf("an admin's removal: %v", err)
	}
	f.must(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhone)})
	if _, has := f.log.State().ApproverKeyOf(kid(t, kPhone)); has {
		t.Error("a removed approver key still admitted")
	}
	if err := f.log.Append(f.sign(kRoot, OpApproverKey, ok(enc(t, kPhone))), t0); err == nil {
		t.Error("a removed approver key enrolled again")
	}
	if _, has := f.log.State().ApproverKeyOf(kid(t, kPhone2)); !has {
		t.Fatal("the other key went with the removal")
	}
	f.must(kRoot, OpPersonRemove, PersonRemove{Email: "ana@example.com"})
	if _, has := f.log.State().ApproverKeyOf(kid(t, kPhone2)); has {
		t.Error("a removed person's approver key still admitted")
	}
}

// A removal on a branch the chain does not choose still drops the key
// (MemberLog.tla: a valid removal denies everywhere).
func TestApproverKeyRemovedOnABranch(t *testing.T) {
	kPhone := p256(42)
	f := newOrg(t)
	f.must(kRoot, OpApproverKey, ApproverKey{Key: enc(t, kPhone), Person: "ana@example.com", RPID: "a.example.com", Origin: "https://a.example.com"})
	h, n := f.log.Head()
	rm := f.on(h, n, kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhone)})
	var other []byte
	for i := 0; other == nil || id(t, other) > id(t, rm); i++ { // the chain takes the lower id: the branch without the removal
		other = f.on(h, n, kRoot, OpPersonAdd, PersonAdd{Email: fmt.Sprintf("zed%d@example.com", i)})
	}
	f.log.Merge(rm, other)
	if hd, _ := f.log.Head(); hd != id(t, other) || !f.log.Valid(id(t, rm)) {
		t.Fatal("setup: the chain is not the branch without the removal")
	}
	if _, has := f.log.State().ApproverKeyOf(kid(t, kPhone)); has {
		t.Error("an approver key removed on a branch still admitted")
	}
}

// A phone app's key (RPID and Origin empty) is enrolled only with a scope
// of WHERE/SERVICE places; a passkey may carry one too.
func TestApproverKeyAppScope(t *testing.T) {
	f := newOrg(t)
	app := func(k crypto.Signer, scope ...string) ApproverKey {
		return ApproverKey{Key: enc(t, k), Person: "ana@example.com", Scope: scope}
	}
	for name, b := range map[string]ApproverKey{
		"an app key with no scope":   app(p256(50)),
		"a scope with no service":    app(p256(50), "machine:db"),
		"a scope of no kind":         app(p256(50), "db/ssh"),
		"a scope of another kind":    app(p256(50), "person:db/ssh"),
		"a place twice":              app(p256(50), "machine:db/ssh", "machine:db/ssh"),
		"an origin and no RP id":     {Key: enc(t, p256(50)), Person: "ana@example.com", Origin: "https://a.example.com", Scope: []string{"machine:db/ssh"}},
		"a passkey with a bad place": {Key: enc(t, p256(50)), Person: "ana@example.com", RPID: "a.example.com", Origin: "https://a.example.com", Scope: []string{"x"}},
	} {
		if err := f.log.Append(f.sign(kRoot, OpApproverKey, b), t0); !errors.Is(err, ErrAuthority) && !errors.Is(err, ErrEntry) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	f.must(kRoot, OpApproverKey, app(p256(51), "machine:db/ssh", "group:web/http"))
	k, ok := f.log.State().ApproverKeyOf(kid(t, p256(51)))
	switch {
	case !ok || !k.App():
		t.Fatalf("the app key: %+v %v", k, ok)
	case !k.InScope("machine:db", "ssh") || !k.InScope("group:web", "http"):
		t.Error("a place of its scope refused")
	case k.InScope("machine:db", "pg") || k.InScope("machine:web", "http"):
		t.Error("a place outside its scope taken")
	}
}
