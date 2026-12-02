// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The request binding (nfltr docs/design/phone-approve.md "Binding the
// approval to the request", spec/phoneapprove RequestBound and
// RequestedOnly): both serving-machine checks admit an approval only with
// the request it answers, signed by the session's own key, and only
// within it. One test per clause; each is admitted without the change.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

// leafKeys: the key of every leaf testOrg.person minted, by its raw bytes,
// so a carrier carries its holder's own signed request (grantCert).
var leafKeys sync.Map

// testRequest is the request every test approval answers (id
// r-12345678 at machine:db-1/pg, for the most, open until t0 + a day); vorg
// set: a vendor's engineer's; who: the Who it asks for ("" its own).
func testRequest(orgID, vorg, who string) []byte {
	b, _ := json.Marshal(GrantAct{OrgID: orgID, Act: GrantRequestAct, ID: "r-12345678", Who: who, Where: "machine:db-1", Service: "pg",
		ForS: int64(MaxGrantFor / time.Second), VOrg: vorg, NotAfter: t0.Add(24 * time.Hour)})
	return b
}

func digestOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// withRequest is approval sa carrying request body, signed by leaf's key.
func withRequest(t testing.TB, sa, body []byte, leaf *x509.Certificate) []byte {
	t.Helper()
	k, ok := leafKeys.Load(string(leaf.Raw))
	if !ok {
		k = newKey(t) // an unknown leaf: a request no key of its signs
	}
	req, err := json.Marshal(SignedAct{Body: body, Sig: ed25519.Sign(k.(ed25519.PrivateKey), append([]byte(GrantActPrefix), body...)), Cert: leaf.Raw})
	check(t, err)
	var s SignedAct
	check(t, json.Unmarshal(sa, &s))
	s.Req = req
	out, err := json.Marshal(s)
	check(t, err)
	return out
}

// carried is approval sa as the issuer carries it for leaf: with the test
// request (its vendor the approval's) unless it carries one already.
func carried(t testing.TB, orgID string, sa []byte, leaf *x509.Certificate) []byte {
	t.Helper()
	var s SignedAct
	var a GrantAct
	if json.Unmarshal(sa, &s) != nil || len(s.Req) != 0 {
		return sa
	}
	_ = json.Unmarshal(s.Body, &a)
	return withRequest(t, sa, testRequest(orgID, a.VOrg, ""), leaf)
}

func TestApprovalBoundToItsRequest(t *testing.T) {
	g := newGrantOrg(t)
	honest := GrantAct{OrgID: g.o.orgID, Act: GrantApproveAct, ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg",
		Until: g.until, NotAfter: g.until}
	if err := g.admit(t, signAct(t, honest, g)); err != nil {
		t.Fatalf("the honest approval: %v", err)
	}
	other := func(edit func(*GrantAct)) []byte {
		a := GrantAct{}
		check(t, json.Unmarshal(testRequest(g.o.orgID, "", ""), &a))
		edit(&a)
		b, _ := json.Marshal(a)
		return b
	}
	carol, _ := g.o.person(t, "carol-1", "carol@acme.com", "ci")
	for what, sa := range map[string][]byte{
		"no request carried": func() []byte {
			var x SignedAct
			check(t, json.Unmarshal(signAct(t, honest, g), &x))
			x.Req = []byte("{}")
			return mustJSON(t, x)
		}(),
		"a request another key signed": withRequest(t, signAct(t, honest, g), testRequest(g.o.orgID, "", ""), carol),
		"a digest of another request":  withRequest(t, signAct(t, withDigest(honest, other(func(a *GrantAct) { a.ForS = 60 })), g), testRequest(g.o.orgID, "", ""), g.bob),
		"another service than asked": withRequest(t, signAct(t, withDigest(honest, other(func(a *GrantAct) { a.Service = "ssh" })), g),
			other(func(a *GrantAct) { a.Service = "ssh" }), g.bob),
		"another place than asked": withRequest(t, signAct(t, withDigest(honest, other(func(a *GrantAct) { a.Where = "machine:db-2" })), g),
			other(func(a *GrantAct) { a.Where = "machine:db-2" }), g.bob),
		"another Who than asked": withRequest(t, signAct(t, withDigest(honest, other(func(a *GrantAct) { a.Who = "person:ana@acme.com" })), g),
			other(func(a *GrantAct) { a.Who = "person:ana@acme.com" }), g.bob),
		"another request id": withRequest(t, signAct(t, withDigest(honest, other(func(a *GrantAct) { a.ID = "r-other-1" })), g),
			other(func(a *GrantAct) { a.ID = "r-other-1" }), g.bob),
		"an end past the request's": func() []byte {
			req := other(func(a *GrantAct) { a.NotAfter = g.at; a.ForS = 60 }) // asked: open until now, for a minute
			return withRequest(t, signAct(t, withDigest(honest, req), g), req, g.bob)
		}(),
		"a request longer than the most": func() []byte {
			req := other(func(a *GrantAct) { a.ForS = int64(MaxGrantFor/time.Second) + 1 })
			return withRequest(t, signAct(t, withDigest(honest, req), g), req, g.bob)
		}(),
	} {
		if err := g.admit(t, sa); err == nil {
			t.Errorf("%s: admitted", what)
		}
	}
}

// An approval's end past its request's is refused even when a hostile
// issuer's carrier ends later (PhoneApprove.tla mutant page-sets-until,
// Issuer.cfg).
func TestApprovalEndBoundUnderLongCarrier(t *testing.T) {
	g := newGrantOrg(t)
	req := testRequest(g.o.orgID, "", "")
	var r GrantAct
	check(t, json.Unmarshal(req, &r))
	end := r.NotAfter.Add(time.Duration(r.ForS) * time.Second)
	long := GrantAct{OrgID: g.o.orgID, Act: GrantApproveAct, ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg",
		Until: end.Add(time.Second), NotAfter: g.until}
	sa := withRequest(t, signAct(t, long, g), req, g.bob)
	gc := g.o.grantCert(t, g.bob, "person:bob@acme.com", "machine:db-1", "pg", end.Add(24*time.Hour), sa)
	if _, _, err := g.o.ver.CheckGrant(gc, g.o.iss, g.bob, g.bobChecked, g.self, []string{"pg"}, g.at); err == nil {
		t.Fatal("an approval past its request's end admitted under a long carrier")
	}
	long.Until = end
	sa = withRequest(t, signAct(t, long, g), req, g.bob)
	gc = g.o.grantCert(t, g.bob, "person:bob@acme.com", "machine:db-1", "pg", end.Add(24*time.Hour), sa)
	if _, until, err := g.o.ver.CheckGrant(gc, g.o.iss, g.bob, g.bobChecked, g.self, []string{"pg"}, g.at); err != nil || until.After(end) {
		t.Fatalf("an approval to its request's end: until %v, %v", until, err)
	}
}

// The cross path: the engineer's own request, its Who and the vendor group
// only when it asked for it; the 7-day cap kept.
func TestCrossApprovalBoundToItsRequest(t *testing.T) {
	x := newXGOrg(t)
	if err := x.admit(t, signed(t, x.act(nil), x.ana, x.anaKey)); err != nil {
		t.Fatalf("the honest approval: %v", err)
	}
	group := testRequest(x.c.orgID, x.vorg, "group:ci")
	byGroup := withRequest(t, signed(t, x.act(func(a *GrantAct) { a.Who = "group:ci"; a.Digest = digestOf(group) }), x.ana, x.anaKey), group, x.eng)
	if err := x.admit(t, byGroup); err != nil {
		t.Fatalf("a group approval the engineer asked for: %v", err)
	}
	if err := x.admit(t, signed(t, x.act(func(a *GrantAct) { a.Who = "group:ci" }), x.ana, x.anaKey)); err == nil {
		t.Error("an approver's widening to the vendor's group admitted (approve --group)")
	}
	if err := x.admit(t, withRequest(t, signed(t, x.act(nil), x.ana, x.anaKey), testRequest(x.c.orgID, x.vorg, ""), x.carol)); err == nil {
		t.Error("a request another key signed admitted")
	}
	if err := x.admit(t, signed(t, x.act(func(a *GrantAct) { a.Digest = digestOf(testRequest(x.c.orgID, "", "")) }), x.ana, x.anaKey)); err == nil {
		t.Error("an approval over a member's request admitted for a vendor")
	}
}

func withDigest(a GrantAct, req []byte) GrantAct {
	a.Digest = digestOf(req)
	return a
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	check(t, err)
	return b
}
