// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// A hosted organisation's issuer puts the entry salt in each leaf; the
// version it builds lists the live members, the root signs it, a peer
// takes it, the hosted signer renews the issuer's leaf with no root, and
// after a revoke the next version revokes the entry and the renewal is
// refused. Before SetHosted a leaf carries no salt (an organisation that
// is not hosted is unchanged).
func TestHostedDelegationFromTheIssuer(t *testing.T) {
	o := newOrg(t)
	plain, _ := o.enrol(t, "p", "web")
	if hasSalt(plain) {
		t.Fatal("a leaf of an organisation not hosted carries a salt")
	}
	o.iss.SetHosted(true)
	s, sk := o.enrol(t, "s", "web")
	o.enrol(t, "a", "db")
	if !hasSalt(s) {
		t.Fatal("a hosted organisation's leaf carries no salt")
	}
	delegate := newKey(t)
	rd, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	version := func(at time.Time) orgid.SignedDelegation {
		t.Helper()
		d, err := o.iss.HostedDelegation(at.UnixMilli(), delegate.Public().(ed25519.PublicKey), rd.Public(), at)
		if err != nil {
			t.Fatal(err)
		}
		sd, err := SignDelegation(o.root, d)
		if err != nil {
			t.Fatal(err)
		}
		return sd
	}
	v, err := orgid.NewHostedVerifier(o.rootCrt, filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	take(t, v, version(t0))
	if h := v.Held(); len(h.Entries) != 3 || len(h.CRL) != 0 {
		t.Fatalf("version: %d entries, %d revoked; want 3, 0", len(h.Entries), len(h.CRL))
	}
	pub := sk.Public().(ed25519.PublicKey)
	der, err := orgid.HostedRenew(delegate, *v.Held(), s, pub, t0.Add(20*time.Hour))
	if err != nil {
		t.Fatalf("the hosted signer did not renew the issuer's leaf: %v", err)
	}
	if _, err := v.Check(parse(t, der), t0.Add(21*time.Hour)); err != nil {
		t.Fatalf("the peer refused the renewal: %v", err)
	}
	if _, err := orgid.HostedRenew(delegate, *v.Held(), plain, plain.PublicKey.(ed25519.PublicKey), t0.Add(time.Hour)); err == nil {
		t.Fatal("a leaf without a salt was renewed")
	}
	if err := o.iss.Revoke("s", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	take(t, v, version(t0.Add(2*time.Hour)))
	if h := v.Held(); len(h.Entries) != 2 || len(h.CRL) != 1 {
		t.Fatalf("after the revoke: %d entries, %d revoked; want 2, 1", len(h.Entries), len(h.CRL))
	}
	if _, err := orgid.HostedRenew(delegate, *v.Held(), s, pub, t0.Add(3*time.Hour)); !errors.Is(err, orgid.ErrDelegation) {
		t.Fatalf("a revoked member was renewed: %v", err)
	}
}

func hasSalt(c *x509.Certificate) bool {
	for _, u := range c.URIs {
		if strings.HasPrefix(u.Path, "/salt/") {
			return true
		}
	}
	return false
}
