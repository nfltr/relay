// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// A vendor's machine checks its customer's serving machine under the
// customer's root and CRL alone: it holds no member log of the customer
// (the relay gives another account none), and a verifier that is not
// Foreign admits no one without it.
func TestForeignVerifierChecksWithoutTheMemberLog(t *testing.T) {
	c := newTestOrg(t, t0)
	db, _ := c.enrol(t, "db-1", "db")
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	check(t, ver.TakeCRL(c.crl(t, t0), c.iss, t0))
	at := t0.Add(time.Minute)
	if _, err := ver.Check(db, c.iss, Peer{Name: "db-1"}, at); !errors.Is(err, ErrNoMemberLog) {
		t.Fatalf("a verifier of the machine's own organisation, no log held: %v", err)
	}
	ver.Foreign()
	id, err := ver.Check(db, c.iss, Peer{Name: "db-1"}, at)
	if err != nil || id.Name != "db-1" {
		t.Fatalf("the customer's db-1 under its root and CRL: %+v, %v", id, err)
	}
	if _, err := ver.Check(db, c.iss, Peer{Name: "db-2"}, at); err == nil {
		t.Error("db-1 was taken for db-2")
	}
	other := newTestOrg(t, t0)
	odb, _ := other.enrol(t, "db-1", "db")
	if _, err := ver.Check(odb, other.iss, Peer{Name: "db-1"}, at); err == nil {
		t.Error("a db-1 of another root was admitted")
	}
	c.revoke(db)
	check(t, ver.TakeCRL(c.crl(t, at), c.iss, at))
	if _, err := ver.Check(db, c.iss, Peer{Name: "db-1"}, at); err == nil {
		t.Error("a revoked db-1 was admitted")
	}
}

// TakeCrossOrg takes the customer's grants from the issuer's answer: the
// issuer under the customer's root, and only grants that issuer signed.
func TestTakeCrossOrgFromTheAnswer(t *testing.T) {
	c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
	m := load(t, dir)
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	ver.Foreign()
	until := time.Now().Add(time.Hour)
	g := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-1", "pg", until, nil)
	forged := newTestOrg(t, t0).grantCert(t, eng, "person:eng@vendor.example", "machine:db-2", "pg", until, nil)
	if err := m.TakeCrossOrg(c.orgID, ver, v.iss, []*x509.Certificate{g}); err == nil {
		t.Fatal("an issuer of another root was taken as the customer's")
	}
	check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, []*x509.Certificate{g, forged}))
	if got := m.CrossFor("db-1", "pg", time.Now()); got != c.orgID {
		t.Errorf("the grant for db-1/pg names organisation %q, want %s", got, c.orgID)
	}
	if got := m.CrossFor("db-2", "pg", time.Now()); got != "" {
		t.Errorf("a grant the customer's issuer did not sign is held for %s", got)
	}
	if held := m.CrossHeld(time.Now()); len(held) != 1 || held[0].Org != c.orgID || held[0].Where != "db-1" || held[0].Service != "pg" || !held[0].Until.Equal(g.NotAfter) {
		t.Errorf("the services held: %+v, want db-1/pg of %s until the grant's end", held, c.orgID)
	}
	if held := m.CrossHeld(until.Add(time.Second)); len(held) != 0 {
		t.Errorf("an ended grant is still held: %+v", held)
	}
	if got := m.CrossFor("web-1", "pg", time.Now()); got != "" {
		t.Errorf("a bare name with no grant is %s's, not this organisation's", got)
	}
}

// A grant the customer revoked is on its CRL, which the vendor's machine
// holds: its session presents the grant still in force, not the revoked
// one that ends later (before: the latest-ending grant was presented, so
// after a revoke a new, shorter grant was never used until the revoked
// one's end), and a service whose only grant is revoked is not held.
func TestCrossGrantRevokedOnTheCRLIsNotPresented(t *testing.T) {
	c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
	m := load(t, dir)
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	ver.Foreign()
	now := time.Now()
	long := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-1", "pg", now.Add(time.Hour), nil)
	short := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-1", "pg", now.Add(time.Minute), nil)
	only := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-2", "pg", now.Add(time.Hour), nil)
	c.revoke(long)
	c.revoke(only)
	check(t, ver.TakeCRL(c.crl(t, now), c.iss, now))
	check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, []*x509.Certificate{long, short, only}))
	cert, err := m.CrossClientTLS(c.orgID, "db-1", "pg", nil).GetClientCertificate(nil)
	check(t, err)
	if n := len(cert.Certificate); n < 2 || string(cert.Certificate[n-2]) != string(short.Raw) {
		t.Error("the session presents the revoked grant, not the one in force")
	}
	if got := m.CrossFor("db-2", "pg", now); got != "" {
		t.Errorf("a service whose only grant is revoked is held for %s", got)
	}
	if held := m.CrossHeld(now); len(held) != 1 || held[0].Where != "db-1" || !held[0].Until.Equal(short.NotAfter) {
		t.Errorf("the services held: %+v, want db-1/pg until the unrevoked grant's end", held)
	}
}

// A direct grant of the customer's approver (TakeDirectGrant, no issuer
// signed it) is a held service too: CrossHeld lists what CrossFor dials.
// A member's direct grant of the machine's own organisation is not.
func TestCrossHeldListsDirectGrants(t *testing.T) {
	c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
	m := load(t, dir)
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	ver.Foreign()
	check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, nil))
	key, err := orglog.KeyID(eng.PublicKey)
	check(t, err)
	now := time.Now()
	until := now.Add(time.Hour).Truncate(time.Second)
	for _, a := range []GrantAct{
		{OrgID: c.orgID, VOrg: "vendor", Act: GrantApproveAct, ID: "r-1", Where: "machine:db-1", Service: "pg", Key: key, NB: now.Add(-time.Minute), Until: until},
		{OrgID: v.orgID, Act: GrantApproveAct, ID: "r-2", Where: "machine:web", Service: "svc", Key: key, NB: now.Add(-time.Minute), Until: until},
	} {
		check(t, m.TakeDirectGrant(mustJSON(t, SignedAct{Body: mustJSON(t, a)})))
	}
	if got := m.CrossFor("db-1", "pg", now); got != c.orgID {
		t.Fatalf("the direct grant for db-1/pg is held for %q, want %s", got, c.orgID)
	}
	if held := m.CrossHeld(now); len(held) != 1 || held[0].Org != c.orgID || held[0].Where != "db-1" || held[0].Service != "pg" || !held[0].Until.Equal(until) {
		t.Errorf("the services held: %+v, want db-1/pg of %s until the direct grant's end", held, c.orgID)
	}
	if held := m.CrossHeld(until); len(held) != 0 {
		t.Errorf("an ended direct grant is still held: %+v", held)
	}
}
