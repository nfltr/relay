// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// TestCrossGrantRefusalReasons: the customer's serving machine refuses a
// vendor's engineer with no grant, on a grant naming another vendor
// organisation, another service, after its end, signed by a person the
// root did not name to approve the service, or held past its CRL's life
// (a withheld revocation), each naming why (nfltr moat row 21's breaking
// cases; CrossGrant.tla InWindow, NamedOnly, CustomerOnly, CRevokeCrlBound).
func TestCrossGrantRefusalReasons(t *testing.T) {
	approved := func(x *xgOrg, edit func(*GrantAct)) []byte { return signed(t, x.act(edit), x.ana, x.anaKey) }
	for _, c := range []struct {
		name, why string
		admit     func(x *xgOrg) error
	}{
		{"no grant", "certificate signed by unknown authority", func(x *xgOrg) error {
			_, err := AdmitClient(x.c.ver, &Rules{}, []*x509.Certificate{x.eng, x.v.iss}, x.self, []string{"pg"}, x.at)
			return err
		}},
		{"wrong vendor organisation", "holds no member log of organisation", func(x *xgOrg) error {
			return x.admit(t, approved(x, func(a *GrantAct) { a.VOrg = strings.Repeat("0", 64) }))
		}},
		{"another service", "the grant is for machine:db-1/web, not db-1", func(x *xgOrg) error {
			// the root's signature: it approves any service, so the service is what refuses
			_, _, err := x.admitAs(t, x.eng, x.v.iss, signed(t, x.act(func(a *GrantAct) { a.Service = "web" }), nil, x.c.rootKey), x.at)
			return err
		}},
		{"expired", "the grant ended at", func(x *xgOrg) error {
			_, _, err := x.admitAs(t, x.eng, x.v.iss, approved(x, nil), x.until)
			return err
		}},
		{"not an approver", "carol@acme.com is not an approver the root named for machine:db-1/pg", func(x *xgOrg) error {
			return x.admit(t, signed(t, x.act(nil), x.carol, x.carolKey))
		}},
		{"longer than 7 days from its signing", "is not within 168h0m0s of its signing", func(x *xgOrg) error {
			return x.admit(t, approved(x, func(a *GrantAct) { a.Until = a.At.Add(MaxCrossGrantLife + time.Second) }))
		}},
		{"the customer's CRL withheld past its life", "the issuer's CRL lapsed", func(x *xgOrg) error {
			// the vendor's CRL is current; the customer's, which would list
			// a revoke, stopped reaching db-1 at t0
			later := t0.Add(crlLife)
			vd, _ := x.c.ver.Vendor(x.vorg, nil, nil)
			check(t, vd.TakeCRL(x.v.crl(t, later), x.v.iss, later))
			x.until = t0.Add(MaxCrossGrantLife)
			_, _, err := x.admitAs(t, x.eng, x.v.iss, approved(x, func(a *GrantAct) { a.Until = x.until }), later)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newXGOrg(t)
			if err := x.admit(t, approved(x, nil)); err != nil {
				t.Fatalf("the honest admission: %v", err)
			}
			err := c.admit(x)
			if err == nil {
				t.Fatal("admitted")
			}
			if !strings.Contains(err.Error(), c.why) {
				t.Fatalf("refused, but not naming %q: %v", c.why, err)
			}
			t.Logf("refused: %v", err)
		})
	}
}

// TestCrossGrantSessionEndsAtTheWindow: the admission's until, the held
// session's timer (Identity.Hold cuts at it), is the grant's end, never
// later, so a window ending mid-session cuts the session then; and a
// customer CRL older than its life ends it at the CRL's NextUpdate when
// that comes first (a withheld revocation: the session lasts at most the
// CRL's 24 h).
func TestCrossGrantSessionEndsAtTheWindow(t *testing.T) {
	x := newXGOrg(t)
	_, until, err := x.admitAs(t, x.eng, x.v.iss, signed(t, x.act(nil), x.ana, x.anaKey), x.at)
	if err != nil || !until.Equal(x.until) {
		t.Fatalf("until %s, want the grant's end %s: %v", until, x.until, err)
	}
	long := func(a *GrantAct) { a.Until = t0.Add(MaxCrossGrantLife) }
	x = newXGOrg(t)
	x.until = t0.Add(MaxCrossGrantLife)
	_, until, err = x.admitAs(t, x.eng, x.v.iss, signed(t, x.act(long), x.ana, x.anaKey), x.at)
	if err != nil || until.After(t0.Add(crlLife)) {
		t.Fatalf("until %s, want at most the customer's CRL's end %s: %v", until, t0.Add(crlLife), err)
	}
}

// TestCrossGrantVendorCRLFollowed: the vendors a serving machine follows
// (HeldVendors: by their organisation id, the CRL mailbox's name) are
// those a grant names until its end; a CRL taken from that mailbox
// (TakeVendorCRL, org/orgenrol followVendors) that lists the engineer
// refuses it at the next check, which cuts its held session (the vendor's
// removal within seconds, CrossGrant.tla VRemoveCrlBound).
func TestCrossGrantVendorCRLFollowed(t *testing.T) {
	x := newXGOrg(t)
	if got := x.c.ver.HeldVendors(x.at); len(got) != 0 {
		t.Fatalf("followed with no grant naming it: %v", got)
	}
	x.c.ver.mu.Lock()
	x.c.ver.want(x.vorg, x.until)
	x.c.ver.mu.Unlock()
	if got := x.c.ver.HeldVendors(x.at); len(got) != 1 || got[x.vorg] != x.v.orgID {
		t.Fatalf("HeldVendors %v, want %s: %s", got, x.vorg, x.v.orgID)
	}
	if got := x.c.ver.HeldVendors(x.until); len(got) != 0 {
		t.Fatalf("followed after the grant's end: %v", got)
	}
	sa := signed(t, x.act(nil), x.ana, x.anaKey)
	if err := x.admit(t, sa); err != nil {
		t.Fatal(err)
	}
	x.v.revoke(x.eng)
	at := t0.Add(time.Second)
	if err := x.c.ver.TakeVendorCRL("not-held", x.v.crl(t, at), x.v.iss, at); err == nil {
		t.Fatal("took a CRL of an organisation it holds no grant of")
	}
	check(t, x.c.ver.TakeVendorCRL(x.vorg, x.v.crl(t, at), x.v.iss, at))
	if err := x.admit(t, sa); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("the vendor's CRL lists eng-1: %v", err)
	}
}

// TestVendorOrgID: a vendor's request shows the organisation id its
// genesis entry's root names, and only for the genesis id the grant will
// pin: another log's genesis, or an entry that is no genesis, names none
// (the approver's machine checks it before it signs; nfltr access approve).
func TestVendorOrgID(t *testing.T) {
	x := newXGOrg(t)
	lines := x.v.memberLog(t).log.Lines()
	der, err := x509.MarshalPKIXPublicKey(x.v.rootKey.Public())
	check(t, err)
	sum := sha256.Sum256(der)
	want := "o-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])) // org/orgpki OrgID
	if id, err := VendorOrgID(lines[0], x.vorg); err != nil || id != want {
		t.Fatalf("VendorOrgID %q, want %s: %v", id, want, err)
	}
	if _, err := VendorOrgID(x.c.memberLog(t).log.Lines()[0], x.vorg); err == nil {
		t.Fatal("another organisation's genesis named the vendor")
	}
	if _, err := VendorOrgID(lines[len(lines)-1], x.vorg); err == nil || len(lines) < 2 {
		t.Fatalf("an entry that is no genesis named an id (%d lines): %v", len(lines), err)
	}
}

// TestCrossGrantFreshBound: a service with fresh: bounds a vendor's
// engineer by the customer's CRL, the one that lists its grant's revoke
// (the four certificates' last issuer): admitted until that CRL's
// ThisUpdate + fresh, refused from then (moat row 21 on db-1 once row 8
// set fresh: 2h).
func TestCrossGrantFreshBound(t *testing.T) {
	x := newXGOrg(t)
	sa := signed(t, x.act(nil), x.ana, x.anaKey)
	gc := x.c.grantCert(t, x.eng, "person:eng@vendor.example", "machine:db-1", "pg", x.until, sa)
	certs := []*x509.Certificate{x.eng, x.v.iss, gc, x.c.iss}
	until, err := AdmitClient(x.c.ver, &Rules{}, certs, x.self, []string{"pg"}, x.at)
	if err != nil {
		t.Fatal(err)
	}
	fresh := 10 * time.Minute
	b, err := x.c.ver.FreshBound(certs, fresh, until, x.at)
	if err != nil || !b.Equal(t0.Add(fresh)) {
		t.Fatalf("bound %s, want the customer's CRL's ThisUpdate + %s (%s): %v", b, fresh, t0.Add(fresh), err)
	}
	if _, err := x.c.ver.FreshBound(certs, fresh, until, t0.Add(fresh)); err == nil {
		t.Fatal("admitted past the bound")
	}
}
