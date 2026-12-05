// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/ed25519"
	"crypto/x509"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// A direct cross-organisation grant (crossgrant.go, CrossGrant.tla with a
// key): ana approves eng-1's request for db-1/pg with eng-1's key named;
// eng-1's own key carries it, no issuer signs anything db-1 admits by.

// crossDirect is ana's direct approval of eng-1's request, changed by
// edit, carrying the request eng-1 signed.
func (x *xgOrg) crossDirect(t *testing.T, edit func(*GrantAct)) []byte {
	t.Helper()
	k, err := orglog.KeyID(x.eng.PublicKey)
	check(t, err)
	body := x.act(func(a *GrantAct) {
		a.Key = k
		if edit != nil {
			edit(a)
		}
	})
	return withRequest(t, signed(t, body, x.ana, x.anaKey), testRequest(x.c.orgID, x.vorg, ""), x.eng)
}

// admitDirect is db-1's check of eng-1 presenting sa in a carrier its own
// key signs, beside the customer's issuer (the CRL db-1 reads for it).
func (x *xgOrg) admitDirect(t *testing.T, sa []byte, at time.Time) (time.Time, error) {
	t.Helper()
	k, _ := leafKeys.Load(string(x.eng.Raw))
	gc, err := DirectCarrier(sa, x.eng, k.(ed25519.PrivateKey))
	check(t, err)
	_, until, err := x.c.ver.CheckCrossGrant(gc, x.c.iss, x.eng, x.v.iss, x.self, []string{"pg"}, at)
	return until, err
}

// TestCrossDirectNeedsNoIssuer: admitted until the grant's end (the CRL's
// NextUpdate is later), and through AdmitClient's four certificates,
// recorded as the grant, its approver and the vendor.
func TestCrossDirectNeedsNoIssuer(t *testing.T) {
	x := newXGOrg(t)
	sa := x.crossDirect(t, nil)
	if until, err := x.admitDirect(t, sa, x.at); err != nil || !until.Equal(x.until) {
		t.Fatalf("until %s, %v", until, err)
	}
	k, _ := leafKeys.Load(string(x.eng.Raw))
	gc, err := DirectCarrier(sa, x.eng, k.(ed25519.PrivateKey))
	check(t, err)
	certs := []*x509.Certificate{x.eng, x.v.iss, gc, x.c.iss}
	if by := AdmittedBy(x.c.ver, &Rules{}, certs, x.self, []string{"pg"}, x.at); by != "grant r-12345678 by ana@acme.com for "+x.vorg+" ("+x.v.orgID+")" {
		t.Fatalf("admitted by %q", by)
	}
}

// mutant direct-any-key (CrossGrant.tla DirectKeyOnly): a grant naming
// another key admits not eng-1's.
func TestCrossDirectOtherKey(t *testing.T) {
	x := newXGOrg(t)
	other, err := orglog.KeyID(newKey(t).Public())
	check(t, err)
	_, err = x.admitDirect(t, x.crossDirect(t, func(a *GrantAct) { a.Key = other }), x.at)
	refusedWith(t, "direct-any-key", err, "another key's")
}

// mutant direct-no-cap (CapOnly): the root's rule caps pg at 10 minutes.
func TestCrossDirectPastCap(t *testing.T) {
	x := newXGOrg(t)
	cl := x.c.memberLog(t)
	cl.sign(x.c.rootKey, orglog.OpApprovers, orglog.Approvers{Service: "pg", Place: "machine:db-1", Persons: []string{"ana@acme.com"}, MaxS: 600})
	_, err := cl.take(x.c.ver)
	check(t, err)
	_, err = x.admitDirect(t, x.crossDirect(t, nil), x.at)
	refusedWith(t, "direct-no-cap", err, "cap")
	if _, err := x.admitDirect(t, x.crossDirect(t, func(a *GrantAct) { a.Until = a.NB.Add(10 * time.Minute) }), x.at); err != nil {
		t.Fatalf("a grant within the cap: %v", err)
	}
}

// mutant direct-revoke-ignored (HeldCuts): ana's own revoke, or the
// root's, reaching db-1 refuses the grant; carol's changes nothing.
func TestCrossDirectRevoke(t *testing.T) {
	x := newXGOrg(t)
	check(t, x.c.ver.TakeGrantRevoke(revokeAct(t, x.c.orgID, "r-12345678", x.carol, x.carolKey)))
	if _, err := x.admitDirect(t, x.crossDirect(t, nil), x.at); err != nil {
		t.Fatalf("carol's revoke of ana's grant: %v", err)
	}
	check(t, x.c.ver.TakeGrantRevoke(revokeAct(t, x.c.orgID, "r-12345678", x.ana, x.anaKey)))
	_, err := x.admitDirect(t, x.crossDirect(t, nil), x.at)
	refusedWith(t, "direct-revoke-ignored (approver)", err, "revoked")

	x = newXGOrg(t)
	check(t, x.c.ver.TakeGrantRevoke(revokeAct(t, x.c.orgID, "r-12345678", nil, x.c.rootKey)))
	_, err = x.admitDirect(t, x.crossDirect(t, nil), x.at)
	refusedWith(t, "direct-revoke-ignored (root)", err, "revoked")
}

// mutant direct-crl-ignored (CRevokeCrlBound): the customer's CRL listing
// the request's direct serial refuses it; a lapsed one fails closed.
func TestCrossDirectListed(t *testing.T) {
	x := newXGOrg(t)
	x.c.revoked = append(x.c.revoked, DirectSerial(x.c.orgID, "r-12345678"))
	x.c.takeCRL(t, x.at)
	_, err := x.admitDirect(t, x.crossDirect(t, nil), x.at)
	refusedWith(t, "direct-crl-ignored", err, "revoked")

	x = newXGOrg(t)
	_, err = x.admitDirect(t, x.crossDirect(t, nil), t0.Add(crlLife))
	refusedWith(t, "direct-crl-ignored (lapsed)", err, "")
}
