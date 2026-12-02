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
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orggossip"
)

// xgOrg: a customer organisation (its CRL and log held by its serving
// machine db-1: ana approves machine:db-1/pg, carol approves nothing) and
// a vendor organisation whose log binds eng-1 to eng@vendor.example in
// group ci; db-1 holds the vendor's log, checkpoint and CRL (Vendor).
type xgOrg struct {
	c, v       *testOrg
	vorg       string
	ana, carol *x509.Certificate
	anaKey     ed25519.PrivateKey
	carolKey   ed25519.PrivateKey
	eng        *x509.Certificate
	self       Checked
	at, until  time.Time
}

func newXGOrg(t *testing.T) *xgOrg {
	t.Helper()
	x := &xgOrg{c: newTestOrg(t, t0), v: newTestOrg(t, t0), at: t0.Add(time.Minute), until: t0.Add(30 * time.Minute),
		self: Checked{Name: "db-1", Groups: []string{"db"}}}
	x.c.takeCRL(t, t0)
	cl := x.c.memberLog(t)
	x.ana, x.anaKey = x.c.person(t, "ana-1", "ana@acme.com", "ci")
	x.carol, x.carolKey = x.c.person(t, "carol-1", "carol@acme.com", "ci")
	cl.add(x.ana)
	cl.add(x.carol)
	cl.approvers("pg", "machine:db-1", "ana@acme.com")
	_, err := cl.take(x.c.ver)
	check(t, err)
	vl := x.v.memberLog(t)
	x.eng, _ = x.v.person(t, "eng-1", "eng@vendor.example", "ci")
	vl.add(x.eng)
	x.vorg = vl.log.Org()
	x.vendor(t, x.v, x.vorg)
	return x
}

// vendor is db-1 holding o's log, checkpoint and CRL as vendor vorg.
func (x *xgOrg) vendor(t *testing.T, o *testOrg, vorg string) {
	t.Helper()
	vd, err := x.c.ver.Vendor(vorg, o.root, o.rec)
	check(t, err)
	_, err = o.memberLog(t).take(vd)
	check(t, err)
	check(t, vd.TakeCRL(o.crl(t, t0), o.iss, t0))
}

// act is the honest approval of eng-1's request for db-1/pg, changed by
// edit, unsigned.
func (x *xgOrg) act(edit func(*GrantAct)) []byte {
	a := GrantAct{OrgID: x.c.orgID, Act: GrantApproveAct, ID: "r-12345678", VOrg: x.vorg, Who: "person:eng@vendor.example",
		Where: "machine:db-1", Service: "pg", At: t0, NB: t0, Until: x.until, NotAfter: x.until, Rec: RecSessions, Digest: digestOf(testRequest(x.c.orgID, x.vorg, ""))}
	if edit != nil {
		edit(&a)
	}
	b, _ := json.Marshal(a)
	return b
}

// signed is body signed by key with cert (nil: a root's act, no
// certificate).
func signed(t testing.TB, body []byte, cert *x509.Certificate, key any) []byte {
	t.Helper()
	msg := append([]byte(GrantActPrefix), body...)
	sa := SignedAct{Body: body}
	switch k := key.(type) {
	case ed25519.PrivateKey:
		sa.Sig = ed25519.Sign(k, msg)
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
		check(t, err)
		sa.Sig = sig
	}
	if cert != nil {
		sa.Cert = cert.Raw
	}
	b, err := json.Marshal(sa)
	check(t, err)
	return b
}

// admit is db-1's check of leaf (vissuer's) for pg at at by the customer's
// grant certificate carrying approval sa.
func (x *xgOrg) admitAs(t *testing.T, leaf, vissuer *x509.Certificate, sa []byte, at time.Time) (Grant, time.Time, error) {
	t.Helper()
	var a GrantAct
	var s SignedAct
	_ = json.Unmarshal(sa, &s)
	_ = json.Unmarshal(s.Body, &a)
	gc := x.c.grantCert(t, leaf, a.Who, a.Where, a.Service, x.until, sa)
	return x.c.ver.CheckCrossGrant(gc, x.c.iss, leaf, vissuer, x.self, []string{"pg"}, at)
}

func (x *xgOrg) admit(t *testing.T, sa []byte) error {
	t.Helper()
	_, _, err := x.admitAs(t, x.eng, x.v.iss, sa, x.at)
	return err
}

// TestCrossGrantAdmitsTheVendorsEngineer: the customer's approver's grant
// to the vendor's person, the root's, and one to the vendor's group each
// admit eng-1 until the grant's end; through AdmitClient's four
// certificates too, recorded as the grant, its approver and the vendor.
func TestCrossGrantAdmitsTheVendorsEngineer(t *testing.T) {
	x := newXGOrg(t)
	for name, sa := range map[string][]byte{
		"approver": signed(t, x.act(nil), x.ana, x.anaKey),
		"root":     signed(t, x.act(nil), nil, x.c.rootKey),
		"group": withRequest(t, signed(t, x.act(func(a *GrantAct) { a.Who = "group:ci"; a.Digest = digestOf(testRequest(x.c.orgID, x.vorg, "group:ci")) }), x.ana, x.anaKey),
			testRequest(x.c.orgID, x.vorg, "group:ci"), x.eng), // the engineer asked for its group (nfltr access request --group)
	} {
		g, until, err := x.admitAs(t, x.eng, x.v.iss, sa, x.at)
		if err != nil || !until.Equal(x.until) || g.VOrg != x.vorg {
			t.Fatalf("%s: %+v until %s, %v", name, g, until, err)
		}
	}
	gc := x.c.grantCert(t, x.eng, "person:eng@vendor.example", "machine:db-1", "pg", x.until, signed(t, x.act(nil), x.ana, x.anaKey))
	certs := []*x509.Certificate{x.eng, x.v.iss, gc, x.c.iss}
	if by := AdmittedBy(x.c.ver, &Rules{}, certs, x.self, []string{"pg"}, x.at); by != "grant r-12345678 by ana@acme.com for "+x.vorg+" ("+x.v.orgID+")" {
		t.Fatalf("admitted by %q", by)
	}
}

// TestCrossGrantNotAMembersGrant: a cross-organisation approval admits no
// member of the customer's organisation as a member's grant, and a
// member's own grant check refuses it.
func TestCrossGrantNotAMembersGrant(t *testing.T) {
	g := newGrantOrg(t)
	a := approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, g.ana, g.anaKey)
	var sa SignedAct
	check(t, json.Unmarshal(a, &sa))
	var act GrantAct
	check(t, json.Unmarshal(sa.Body, &act))
	act.VOrg = "o-elsewhere"
	body, _ := json.Marshal(act)
	if err := g.admit(t, signed(t, body, g.ana, g.anaKey)); err == nil || !strings.Contains(err.Error(), "not this organisation's approval") {
		t.Fatalf("a member's grant check took a cross-organisation approval: %v", err)
	}
}

// TestCrossGrantVendorRemovalAndCRL: the vendor's removal of eng-1 (a log
// entry db-1 takes) or its CRL listing eng-1 refuses it; a lapsed vendor
// CRL refuses it (CrossGrant.tla VRemoveBound, VRemoveCrlBound).
func TestCrossGrantVendorRemovalAndCRL(t *testing.T) {
	sa := func(x *xgOrg) []byte { return signed(t, x.act(nil), x.ana, x.anaKey) }
	x := newXGOrg(t)
	if _, _, err := x.admitAs(t, x.eng, x.v.iss, sa(x), t0.Add(crlLife)); err == nil {
		t.Fatal("admitted after the vendor's CRL lapsed")
	}
	x.v.revoke(x.eng)
	vd, _ := x.c.ver.Vendor(x.vorg, nil, nil)
	check(t, vd.TakeCRL(x.v.crl(t, t0.Add(time.Second)), x.v.iss, t0.Add(time.Second)))
	if err := x.admit(t, sa(x)); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("the vendor's CRL lists eng-1: %v", err)
	}
	x = newXGOrg(t)
	x.v.memberLog(t).remove(x.eng)
	vd, _ = x.c.ver.Vendor(x.vorg, nil, nil)
	_, err := x.v.memberLog(t).take(vd)
	check(t, err)
	if err := x.admit(t, sa(x)); err == nil {
		t.Fatal("admitted after the vendor removed eng-1")
	}
}

// TestCrossGrantCustomerRevokes: the customer's CRL listing the grant
// refuses it.
func TestCrossGrantCustomerRevokes(t *testing.T) {
	x := newXGOrg(t)
	sa := signed(t, x.act(nil), x.ana, x.anaKey)
	gc := x.c.grantCert(t, x.eng, "person:eng@vendor.example", "machine:db-1", "pg", x.until, sa)
	x.c.revoke(gc)
	x.c.takeCRL(t, t0.Add(time.Second))
	if _, _, err := x.c.ver.CheckCrossGrant(gc, x.c.iss, x.eng, x.v.iss, x.self, []string{"pg"}, x.at); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("a revoked grant: %v", err)
	}
}

// TestCrossGrantVendorFromTheHeadExchange (phase 2 step 2): a serving
// machine that holds nothing of the vendor answers ErrVendorUnheld for a
// grant its approver signed, then takes the vendor's root, log, checkpoint
// and CRL from the client's head exchange and admits; it takes no
// organisation no such grant named, and a proof whose log is another
// genesis pins nothing.
func TestCrossGrantVendorFromTheHeadExchange(t *testing.T) {
	x := newXGOrg(t)
	delete(x.c.ver.vendors, x.vorg)
	proof := orggossip.VendorProof{Root: x.v.root.Raw, Recovery: x.v.rec.Raw, Issuer: x.v.iss.Raw, CRL: x.v.crl(t, t0), Entries: x.v.ml.lines()}
	peer := orggossip.Gossip{Org: x.vorg, Checkpoint: x.v.ml.checkpoint()}
	if err := x.c.ver.TakeVendor(x.vorg, peer, proof, x.at); err == nil {
		t.Fatal("took an organisation no grant named")
	}
	sa := signed(t, x.act(nil), x.ana, x.anaKey)
	if err := x.admit(t, sa); !errors.Is(err, orggossip.ErrVendorUnheld) {
		t.Fatalf("before the exchange: %v, want ErrVendorUnheld", err)
	}
	if err := x.admit(t, signed(t, x.act(nil), x.carol, x.carolKey)); errors.Is(err, orggossip.ErrVendorUnheld) {
		t.Fatal("a grant carol signed made the machine want the vendor")
	}
	check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
	if err := x.admit(t, sa); err != nil {
		t.Fatalf("after the exchange: %v", err)
	}
	y := newXGOrg(t)
	delete(y.c.ver.vendors, y.vorg)
	_ = y.admit(t, signed(t, y.act(nil), y.ana, y.anaKey))
	rogue := newTestOrg(t, t0)
	rl := rogue.memberLog(t)
	bad := orggossip.VendorProof{Root: rogue.root.Raw, Recovery: rogue.rec.Raw, Issuer: rogue.iss.Raw, Entries: rl.lines()}
	if err := y.c.ver.TakeVendor(y.vorg, orggossip.Gossip{Org: y.vorg}, bad, y.at); err == nil || y.c.ver.vendors[y.vorg] != nil {
		t.Fatalf("a proof of another genesis: %v, held %v", err, y.c.ver.vendors[y.vorg] != nil)
	}
}
