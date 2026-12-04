// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// Approver-signed grants with no issuer in the path
// (spec/proverif/approvedirect.pv and its TLA+ model): one test per
// mutant.

// directAct is ana's direct grant to bob's key for machine:db-1/pg from
// g.at to g.until, edit applied before signing.
func (g *grantOrg) directAct(t testing.TB, edit func(*GrantAct)) GrantAct {
	t.Helper()
	k, err := orglog.KeyID(g.bob.PublicKey)
	check(t, err)
	a := GrantAct{OrgID: g.o.orgID, Act: GrantApproveAct, ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg",
		Key: k, NB: g.at, Until: g.until, NotAfter: g.until, Digest: digestOf(testRequest(g.o.orgID, "", ""))}
	if edit != nil {
		edit(&a)
	}
	return a
}

// signedBy is a signed by (cert, key), carrying bob's request.
func (g *grantOrg) signedBy(t testing.TB, a GrantAct, cert *x509.Certificate, key ed25519.PrivateKey) []byte {
	t.Helper()
	body, err := json.Marshal(a)
	check(t, err)
	sa, err := json.Marshal(SignedAct{Body: body, Sig: ed25519.Sign(key, append([]byte(GrantActPrefix), body...)), Cert: cert.Raw})
	check(t, err)
	return withRequest(t, sa, testRequest(g.o.orgID, "", ""), g.bob)
}

func (g *grantOrg) direct(t testing.TB, edit func(*GrantAct)) []byte {
	return g.signedBy(t, g.directAct(t, edit), g.ana, g.anaKey)
}

// admitDirect is db-1's check of bob's session presenting grant sa in the
// carrier bob's own key signs (no issuer).
func (g *grantOrg) admitDirect(t testing.TB, sa []byte, at time.Time) (time.Time, error) {
	t.Helper()
	k, _ := leafKeys.Load(string(g.bob.Raw))
	c, err := DirectCarrier(sa, g.bob, k.(ed25519.PrivateKey))
	check(t, err)
	_, until, err := g.o.ver.CheckGrant(c, g.o.iss, g.bob, g.bobChecked, g.self, []string{"pg"}, at)
	return until, err
}

func refusedWith(t *testing.T, mutant string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("mutant %s: admitted", mutant)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("mutant %s: refused for %q, want %q", mutant, err, want)
	}
}

func TestDirectGrantNeedsNoIssuer(t *testing.T) {
	g := newGrantOrg(t)
	until, err := g.admitDirect(t, g.direct(t, nil), g.at)
	if err != nil {
		t.Fatalf("ana's direct grant to bob: %v", err)
	}
	if until.After(g.until) || until.After(t0.Add(crlLife)) {
		t.Fatalf("the session's end %s outlives the grant or the list", until)
	}
	// The carrier is bob's own: no issuer signed it.
	k, _ := leafKeys.Load(string(g.bob.Raw))
	c, err := DirectCarrier(g.direct(t, nil), g.bob, k.(ed25519.PrivateKey))
	check(t, err)
	if c.CheckSignatureFrom(g.o.iss) == nil {
		t.Fatal("the issuer signed the carrier")
	}
}

// mutant unlisted-approver: carol, a member the rule does not name.
func TestDirectUnlistedApprover(t *testing.T) {
	g := newGrantOrg(t)
	carol, ck := g.o.person(t, "carol-1", "carol@acme.com", "ci")
	g.l.add(carol)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	_, err = g.admitDirect(t, g.signedBy(t, g.directAct(t, nil), carol, ck), g.at)
	refusedWith(t, "unlisted-approver", err, "not an approver")
}

// mutant other-requester: a grant to carol's key presented by bob.
func TestDirectOtherRequester(t *testing.T) {
	g := newGrantOrg(t)
	carol, _ := g.o.person(t, "carol-1", "carol@acme.com", "ci")
	ck, err := orglog.KeyID(carol.PublicKey)
	check(t, err)
	_, err = g.admitDirect(t, g.direct(t, func(a *GrantAct) { a.Key = ck }), g.at)
	refusedWith(t, "other-requester", err, "another key's")
}

// mutant expired-accepted: at or past until, and before nb.
func TestDirectExpired(t *testing.T) {
	g := newGrantOrg(t)
	_, err := g.admitDirect(t, g.direct(t, nil), g.until)
	refusedWith(t, "expired-accepted", err, "ended")
	_, err = g.admitDirect(t, g.direct(t, func(a *GrantAct) { a.NB = g.at.Add(time.Minute) }), g.at)
	refusedWith(t, "expired-accepted (early)", err, "starts")
}

// mutant relay-extends: until rewritten after ana signed.
func TestDirectRelayExtends(t *testing.T) {
	g := newGrantOrg(t)
	var sa SignedAct
	check(t, json.Unmarshal(g.direct(t, nil), &sa))
	sa.Body = []byte(strings.Replace(string(sa.Body), g.until.Format(time.RFC3339), g.until.Add(time.Hour).Format(time.RFC3339), 1))
	b, err := json.Marshal(sa)
	check(t, err)
	_, err = g.admitDirect(t, b, g.at)
	refusedWith(t, "relay-extends", err, "not signed by a machine key")
}

// mutant org-unbound: a grant of another organisation, or naming a
// vendor, for a member's key.
func TestDirectOrgUnbound(t *testing.T) {
	g := newGrantOrg(t)
	_, err := g.admitDirect(t, g.direct(t, func(a *GrantAct) { a.OrgID = "0000000000000000" }), g.at)
	refusedWith(t, "org-unbound", err, "not this organisation's approval")
	_, err = g.admitDirect(t, g.direct(t, func(a *GrantAct) { a.VOrg = "vend" }), g.at)
	refusedWith(t, "org-unbound (vendor)", err, "not this organisation's approval")
}

// mutant hosted-grants: the hosted signer's (the issuer's) key signs a
// grant.
func TestDirectHostedSignerGrants(t *testing.T) {
	g := newGrantOrg(t)
	_, err := g.admitDirect(t, g.signedBy(t, g.directAct(t, nil), g.o.iss, g.o.issKey), g.at)
	refusedWith(t, "hosted-grants", err, "not signed by a machine key")
	// It mints a certificate naming ana for a key of its own: the log,
	// not the certificate, names who a key is.
	forged, fk := g.o.person(t, "ana-2", "ana@acme.com", "ci")
	_, err = g.admitDirect(t, g.signedBy(t, g.directAct(t, nil), forged, fk), g.at)
	refusedWith(t, "hosted-grants (minted approver)", err, "not signed by a machine key")
}

// mutant cap: the rule caps pg at 10 minutes; ana signs 29.
func TestDirectGrantPastCap(t *testing.T) {
	g := newGrantOrg(t)
	g.l.sign(g.o.rootKey, orglog.OpApprovers, orglog.Approvers{Service: "pg", Place: "machine:db-1", Persons: []string{"ana@acme.com"}, MaxS: 600})
	_, err := g.l.take(g.o.ver)
	check(t, err)
	_, err = g.admitDirect(t, g.direct(t, nil), g.at)
	refusedWith(t, "cap", err, "cap")
	if _, err := g.admitDirect(t, g.direct(t, func(a *GrantAct) { a.Until = g.at.Add(10 * time.Minute) }), g.at); err != nil {
		t.Fatalf("a grant within the cap: %v", err)
	}
}

// revokeAct is a revoke of request id, signed by key (cert nil: the root).
func revokeAct(t testing.TB, orgID, id string, cert *x509.Certificate, key any) []byte {
	t.Helper()
	body, err := json.Marshal(GrantAct{OrgID: orgID, Act: GrantRevokeAct, ID: id, NotAfter: t0.Add(time.Hour)})
	check(t, err)
	msg := append([]byte(GrantActPrefix), body...)
	sa := SignedAct{Body: body}
	switch k := key.(type) {
	case ed25519.PrivateKey:
		sa.Sig = ed25519.Sign(k, msg)
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(msg)
		sa.Sig, err = ecdsa.SignASN1(rand.Reader, k, sum[:])
		check(t, err)
	}
	if cert != nil {
		sa.Cert = cert.Raw
	}
	b, err := json.Marshal(sa)
	check(t, err)
	return b
}

// mutant revoke-ignored: the root's revoke, sent to the machine or on the
// hosted list (the issuer's CRL, re-dated by the hosted signer).
func TestDirectRootRevoke(t *testing.T) {
	g := newGrantOrg(t)
	check(t, g.o.ver.TakeGrantRevoke(revokeAct(t, g.o.orgID, "r-12345678", nil, g.o.rootKey)))
	_, err := g.admitDirect(t, g.direct(t, nil), g.at)
	refusedWith(t, "revoke-ignored (direct)", err, "revoked")

	g = newGrantOrg(t)
	g.o.revoked = append(g.o.revoked, DirectSerial(g.o.orgID, "r-12345678"))
	g.o.takeCRL(t, g.at)
	_, err = g.admitDirect(t, g.direct(t, nil), g.at)
	refusedWith(t, "revoke-ignored (list)", err, "revoked")
}

// mutant approver-revoke-ignored: ana's own revoke reaches db-1 directly;
// carol's revoke of ana's grant changes nothing.
func TestDirectApproverRevoke(t *testing.T) {
	g := newGrantOrg(t)
	carol, ck := g.o.person(t, "carol-1", "carol@acme.com", "ci")
	g.l.add(carol)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	check(t, g.o.ver.TakeGrantRevoke(revokeAct(t, g.o.orgID, "r-12345678", carol, ck)))
	if _, err := g.admitDirect(t, g.direct(t, nil), g.at); err != nil {
		t.Fatalf("carol's revoke of ana's grant: %v", err)
	}
	check(t, g.o.ver.TakeGrantRevoke(revokeAct(t, g.o.orgID, "r-12345678", g.ana, g.anaKey)))
	_, err = g.admitDirect(t, g.direct(t, nil), g.at)
	refusedWith(t, "approver-revoke-ignored", err, "revoked")
	if g.o.ver.TakeGrantRevoke(revokeAct(t, g.o.orgID, "r-12345678", g.ana, newKey(t))) == nil {
		t.Fatal("a revoke signed by no key its certificate names was taken")
	}
}

// Removing an approver drops its grants: from the rule, or its machine.
func TestDirectApproverRemoved(t *testing.T) {
	g := newGrantOrg(t)
	g.l.approvers("pg", "machine:db-1")
	_, err := g.l.take(g.o.ver)
	check(t, err)
	_, err = g.admitDirect(t, g.direct(t, nil), g.at)
	refusedWith(t, "approver removed from the rule", err, "not an approver")

	g = newGrantOrg(t)
	g.l.remove(g.ana)
	_, err = g.l.take(g.o.ver)
	check(t, err)
	_, err = g.admitDirect(t, g.direct(t, nil), g.at)
	refusedWith(t, "approver's machine removed", err, "not signed by a machine key")
}

// The list must be fresh: a lapsed issuer CRL admits no direct grant.
func TestDirectStaleList(t *testing.T) {
	g := newGrantOrg(t)
	_, _, err := g.o.ver.CheckGrant(func() *x509.Certificate {
		k, _ := leafKeys.Load(string(g.bob.Raw))
		c, err := DirectCarrier(g.direct(t, func(a *GrantAct) { a.Until = t0.Add(2 * crlLife) }), g.bob, k.(ed25519.PrivateKey))
		check(t, err)
		return c
	}(), g.o.iss, g.bob, g.bobChecked, g.self, []string{"pg"}, t0.Add(crlLife))
	refusedWith(t, "stale list", err, "lapsed")
}

// End to end: the requester's machine takes alice's direct grant
// (TakeDirectGrant) and its TLS session to web/svc presents it in a
// carrier its own key signs; web admits it with no issuer-signed grant in
// any status. Another key's grant is not taken.
func TestDirectGrantSession(t *testing.T) {
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web")
	cliCert := o.enrolDir(t, filepath.Join(d, "cli"), "cli", now, "db")
	o.grantFor(t, filepath.Join(d, "cli"), cliCert, now.Add(time.Hour)) // names alice the approver of machine:web/svc in every log copy
	check(t, os.Remove(filepath.Join(d, "cli", StatusFile)))            // and no issuer-carried grant
	web, cli := load(t, filepath.Join(d, "web")), load(t, filepath.Join(d, "cli"))
	if _, err := web.TakeGossip(o.ml.lines(), nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg := cli.ClientTLS("web", func([]*x509.Certificate, time.Time) {})
	cfg.GetClientCertificate = cli.ClientCertificate("svc", "machine:web")
	if err := sessionTLS(t, web, cfg); err == nil {
		t.Fatal("admitted with no grant")
	}
	key, err := orglog.KeyID(cliCert.PublicKey)
	check(t, err)
	until := now.Add(time.Hour)
	req := mustJSON(t, GrantAct{OrgID: o.orgID, Act: GrantRequestAct, ID: "r-1", Where: "machine:web", Service: "svc", ForS: 7200, NotAfter: now.Add(time.Hour)})
	body := mustJSON(t, GrantAct{OrgID: o.orgID, Act: GrantApproveAct, ID: "r-1", Who: KindPerson + ":owner@acme.com", Where: "machine:web", Service: "svc",
		Key: key, NB: now.Add(-time.Minute), Until: until, NotAfter: until, Digest: digestOf(req)})
	sa := withRequest(t, mustJSON(t, SignedAct{Body: body, Sig: ed25519.Sign(o.aliceKey, append([]byte(GrantActPrefix), body...)), Cert: o.alice.Raw}), req, cliCert)
	if err := load(t, filepath.Join(d, "web")).TakeDirectGrant(sa); err == nil {
		t.Fatal("a machine took a grant to another key")
	}
	check(t, cli.TakeDirectGrant(sa))
	if err := sessionTLS(t, web, cfg); err != nil {
		t.Fatalf("the direct grant's session: %v", err)
	}
}

// An approver's revoke reaches a serving machine peer to peer, with no
// list: bob's machine holds carol's revoke of the grant (as any member's
// machine that took it does) and its session to web carries it in the
// head exchange; web refuses the grant from then, and keeps the revoke.
func TestDirectRevokeTravelsPeerToPeer(t *testing.T) {
	f := newGossipFleet(t)
	f.o.allow(t, f.web)                                                 // no rule: only a grant admits bob
	carol, carolKey := f.o.person(t, "carol-1", "carol@acme.com", "ci") // the approver
	f.l.add(carol)
	f.l.approvers("pg", "machine:web", "carol@acme.com")
	for _, n := range []string{"web", "ana", "bob"} {
		f.l.write(f.dir(n))
	}
	for _, m := range []*Identity{f.web, f.ana, f.bob} {
		_, err := m.TakeGossip(f.l.lines(), nil, nil)
		check(t, err)
	}
	now := time.Now()
	key, err := orglog.KeyID(f.bobCert.PublicKey)
	check(t, err)
	req := mustJSON(t, GrantAct{OrgID: f.o.orgID, Act: GrantRequestAct, ID: "r-1", Where: "machine:web", Service: "pg", ForS: 7200, NotAfter: now.Add(time.Hour)})
	body := mustJSON(t, GrantAct{OrgID: f.o.orgID, Act: GrantApproveAct, ID: "r-1", Who: KindPerson + ":owner@acme.com", Where: "machine:web", Service: "pg", // bob's log person
		Key: key, NB: now.Add(-time.Minute), Until: now.Add(time.Hour), NotAfter: now.Add(time.Hour), Digest: digestOf(req)})
	sa := withRequest(t, mustJSON(t, SignedAct{Body: body, Sig: ed25519.Sign(carolKey, append([]byte(GrantActPrefix), body...)), Cert: carol.Raw}), req, f.bobCert)
	bk, _ := leafKeys.Load(string(f.bobCert.Raw))
	carrier, err := DirectCarrier(sa, f.bobCert, bk.(ed25519.PrivateKey))
	check(t, err)
	chain := []*x509.Certificate{f.bobCert, f.o.iss, carrier}
	if _, err := f.web.CheckClient(chain, []string{"pg"}, now); err != nil {
		t.Fatalf("carol's direct grant: %v", err)
	}
	if !f.bob.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-1", carol, carolKey)}) {
		t.Fatal("bob's machine did not take carol's revoke")
	}
	_, _ = f.session(t, f.bob, f.bobCert) // its verdict: refused (no rule; the grant revoked)
	if _, err := f.web.CheckClient(chain, []string{"pg"}, now); err == nil {
		t.Fatal("web admits the grant after the revoke reached it")
	}
	if _, err := load(t, f.dir("web")).CheckClient(chain, []string{"pg"}, now); err == nil {
		t.Fatal("web, restarted, admits the grant again: the revoke was not kept")
	}
}
