// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orghosted"
	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/org/orgissuer"
	"github.com/nfltr/relay/org/orgmachine"
	"github.com/nfltr/relay/org/orgpki"
)

// hostedRelay is the test relay with a hosted signer: the newest version
// put, and renewals of a listed, unrevoked entry under it, same key and
// names, ending by its end (as the relay server's hostedRenew).
type hostedRelay struct {
	*relay
	delegate ed25519.PrivateKey
	root     *x509.Certificate
	orgID    string
	mu       sync.Mutex
	sd       []byte
	now      func() time.Time
	crl, iss []byte // the issuer's last CRL put, and its certificate (DER)
}

// OrgHostedStamp is the hosted signer's stamp now over the issuer's last
// CRL put (the relay server's hostedStamps); nil before any.
func (h *hostedRelay) OrgHostedStamp(_ context.Context, orgID string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if orgID != h.orgID || h.crl == nil {
		return nil, nil
	}
	l, err := x509.ParseRevocationList(h.crl)
	if err != nil {
		return nil, err
	}
	ss, err := orghosted.SignStamp(h.delegate, orghosted.Stamp{OrgID: orgID, Number: l.Number.Int64(), CRLHash: orghosted.CRLHash(h.crl), At: h.now()})
	if err != nil {
		return nil, err
	}
	return json.Marshal(orghosted.StampAnswer{Stamp: ss, CRL: h.crl, Issuer: h.iss})
}

func (h *hostedRelay) put(t *testing.T, sd orghosted.SignedDelegation) {
	t.Helper()
	b, err := json.Marshal(sd)
	check(t, err)
	h.mu.Lock()
	h.sd = b
	h.mu.Unlock()
}

func (h *hostedRelay) OrgHostedVersion(_ context.Context, orgID string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if orgID != h.orgID {
		return nil, nil
	}
	return h.sd, nil
}

func (h *hostedRelay) OrgHostedRenew(_ context.Context, orgID string, der []byte) ([]byte, error) {
	b, _ := h.OrgHostedVersion(context.Background(), orgID)
	var sd orghosted.SignedDelegation
	if err := json.Unmarshal(b, &sd); err != nil {
		return nil, err
	}
	held, err := orghosted.Verify(sd, h.root, orgID)
	if err != nil {
		return nil, err
	}
	cur, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	e, err := orghosted.LeafEntry(cur)
	if err != nil {
		return nil, err
	}
	if !held.Lists(e) {
		return nil, errors.New("not a listed, unrevoked member")
	}
	now := h.now()
	end := now.Add(orghosted.CertLife)
	if held.Until.Before(end) {
		end = held.Until
	}
	tmpl := &x509.Certificate{SerialNumber: cur.SerialNumber, Subject: pkix.Name{CommonName: cur.Subject.CommonName, OrganizationalUnit: cur.Subject.OrganizationalUnit}, // the serial kept, as the relay server's hosted signer does (its CRL revokes it)
		DNSNames: cur.DNSNames, URIs: cur.URIs, EmailAddresses: cur.EmailAddresses, NotBefore: now.Add(-time.Minute), NotAfter: end}
	return x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{Subject: pkix.Name{CommonName: orgid.HostedSignerName}}, cur.PublicKey, h.delegate)
}

// TestHostedMembersRenewThroughTheRelayIssuerOff (r112 HOSTEDMEMBER; the
// relay server's spec/HostedIssuer): the issuer's machine off past every
// issuer certificate's life, two members renew through the relay's hosted
// signer (Keeper.renew's fallback), their certificate files take the
// delegation form and load again, and each admits the other by its leaf
// alone; once the root revokes one, the next version reaches the other,
// which refuses it, and the hosted signer renews it no more.
func TestHostedMembersRenewThroughTheRelayIssuerOff(t *testing.T) {
	rd, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	f := newLogFleetWith(t, func(f *logFleet) {
		pk, err := x509.MarshalPKCS8PrivateKey(rd)
		check(t, err)
		check(t, os.WriteFile(filepath.Join(f.org.dir, orgissuer.RedateKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600))
	})
	_, dk, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	hr := &hostedRelay{relay: f.relay, delegate: dk, root: f.org.root(t), orgID: f.org.id, now: f.clk.Now}
	open := func(name string, groups ...string) (*orgmachine.Machine, string) {
		dir := filepath.Join(t.TempDir(), name)
		_, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, groups...), name, hang, f.clk.Now)
		check(t, err)
		m, err := orgmachine.Open(dir)
		check(t, err)
		return m, dir
	}
	web, webDir := open("web-1", "web")
	db, dbDir := open("db-1", "db")
	n := int64(0)
	version := func() orghosted.SignedDelegation {
		n++
		var sd orghosted.SignedDelegation
		f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
			d, err := iss.HostedDelegation(n, dk.Public().(ed25519.PublicKey), rd.Public(), f.clk.Now())
			check(t, err)
			sd, err = orgpki.SignDelegation(f.org.rootKey, d)
			check(t, err)
		})
		return sd
	}
	hr.put(t, version())
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) { // the issuer's last CRL put, which the hosted signer stamps daily
		hr.crl, err = iss.CRL(f.clk.Now())
		check(t, err)
		hr.iss = iss.Cert().Raw
	})
	f.relay.mu.Lock() // the issuer's machine off: no request reaches it
	f.relay.drop = func(box string, _ []byte) bool { return box == orgpki.EnrolMailbox(f.org.id) }
	f.relay.mu.Unlock()
	f.clk.Add(30 * time.Hour)
	for _, m := range []*orgmachine.Machine{web, db} {
		k := Keeper{Mailbox: hr, Machine: m, Logger: quiet(), Now: f.clk.Now, AnswerWait: 50 * time.Millisecond, RetryWait: 10 * time.Millisecond, FollowEvery: time.Hour}
		check(t, k.renew(f.ctx, ""))
		if cur, _ := m.Current(); !orgid.Hosted(cur) || !f.clk.Now().Before(cur.NotAfter) {
			t.Fatalf("%s holds %s's certificate to %s", cur.Subject.CommonName, cur.Issuer.CommonName, cur.NotAfter)
		}
		if due := m.RenewDue(f.clk.Now()); !due.After(f.clk.Now()) {
			t.Fatalf("a hosted renewal is due at once (%s)", due)
		}
	}
	reopened, err := orgmachine.Open(webDir) // the delegation form loads, after a restart too
	check(t, err)
	if _, err := reopened.TakeGossip(db.GossipLines("", 0), nil, nil); err != nil { // the log's join of db-1 (followLog carries it)
		t.Fatal(err)
	}
	wc, _ := reopened.Current()
	dc, _ := db.Current()
	now := f.clk.Now()
	if _, err := db.CheckServer([]*x509.Certificate{wc}, "web-1", now); err != nil {
		t.Fatalf("db-1 refused web-1's hosted certificate: %v", err)
	}
	if _, err := reopened.CheckServerGroup([]*x509.Certificate{dc}, "db", now); err != nil {
		t.Fatalf("web-1 refused db-1's hosted certificate: %v", err)
	}
	// A client process's identity (orgid.Load: nfltr pipe, forward) loads
	// a hosted certificate and admits a hosted server by its leaf alone.
	dbID, err := orgid.Load(dbDir)
	if err != nil {
		t.Fatalf("db-1's client identity does not load its hosted certificate: %v", err)
	}
	if _, err := dbID.CheckServer([]*x509.Certificate{wc}, "web-1", now); err != nil {
		t.Fatalf("db-1's client identity refused web-1's hosted certificate: %v", err)
	}
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) { check(t, iss.Revoke("db-1", f.clk.Now())) }) // the root's machine, back for a moment
	v2 := version()
	hr.put(t, v2)
	if took, err := reopened.TakeDelegation(v2); !took || err != nil {
		t.Fatalf("web-1 did not take the version revoking db-1: %v %v", took, err)
	}
	if _, err := reopened.CheckServerGroup([]*x509.Certificate{dc}, "db", now); err == nil {
		t.Fatal("web-1 admitted db-1 after the root revoked it")
	}
	k := Keeper{Mailbox: hr, Machine: db, Logger: quiet(), Now: f.clk.Now, AnswerWait: 50 * time.Millisecond, RetryWait: 10 * time.Millisecond, FollowEvery: time.Hour}
	f.clk.Add(20 * time.Hour)
	if err := k.renew(f.ctx, ""); err == nil {
		t.Fatal("the hosted signer renewed a revoked member")
	}
}

// TestServedIssuerTurnsHostedWithTheRedateKey (r112 HOSTEDSIGNERB): the
// re-date key nfltr org delegate writes into the serving issuer's
// directory (no log line) makes the serving issuer hosted at once: a
// machine joining after it holds a leaf with its entry salt, which the
// relay's hosted signer renews. The serving issuer opened before it
// issued leaves without one until a log line from another process.
func TestServedIssuerTurnsHostedWithTheRedateKey(t *testing.T) {
	f := newLogFleet(t)
	before, err := JoinByCode(f.ctx, f.relay, filepath.Join(t.TempDir(), "web-1"), f.org.pins, f.org.id, f.code(t, "web"), "web-1", hang, f.clk.Now)
	check(t, err)
	if orghosted.URIValue(before.Cert, orghosted.SaltURIPath) != "" {
		t.Fatal("a leaf of an organisation that is not hosted carries an entry salt")
	}
	rd, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	pk, err := x509.MarshalPKCS8PrivateKey(rd)
	check(t, err)
	check(t, os.WriteFile(filepath.Join(f.org.dir, orgissuer.RedateKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600))
	after, err := JoinByCode(f.ctx, f.relay, filepath.Join(t.TempDir(), "db-1"), f.org.pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	check(t, err)
	if orghosted.URIValue(after.Cert, orghosted.SaltURIPath) == "" {
		t.Fatalf("db-1 joined after the re-date key and holds no entry salt: %v", after.Cert.URIs)
	}
}
