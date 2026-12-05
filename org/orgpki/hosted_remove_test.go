// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// A person removed with the root's signature away (the relay server's
// spec/HostedIssuer/HostedRemove.tla): the issuer's CRL revokes their
// machines by serial, a hosted renewal keeps the serial, and members
// enforce it.

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orghosted"
	"github.com/nfltr/relay/client/orgid"
)

// renewKeep is the hosted signer's renewal of leaf at now, keeping its
// serial (the relay server's hostedRenew).
func (h *hostedOrg) renewKeep(t *testing.T, leaf *x509.Certificate, now time.Time) *x509.Certificate {
	t.Helper()
	salt, err := base64.RawURLEncoding.DecodeString(orghosted.URIValue(leaf, orghosted.SaltURIPath))
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, issueHostedSN(t, h.delegate, h.iss.OrgID(), leaf.Subject.CommonName, leaf.Subject.OrganizationalUnit,
		leaf.PublicKey.(ed25519.PublicKey), salt, orghosted.NamesOf(leaf), now, h.ver.Root().NotAfter, leaf.SerialNumber))
}

// peer-no-crl: once a member holds the issuer's CRL revoking s, s's hosted
// renewal is refused, after that CRL lapsed too; a, not revoked, is still
// admitted.
func TestHostedRenewalRevokedByTheIssuersCRL(t *testing.T) {
	h := newHostedOrg(t)
	now := t0.Add(time.Hour)
	c := h.renewKeep(t, h.s, now)
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err != nil {
		t.Fatalf("s's hosted renewal refused before the removal: %v", err)
	}
	if err := h.iss.Revoke("s", now); err != nil {
		t.Fatal(err)
	}
	h.takeCRL(t, now)
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err == nil || !strings.Contains(err.Error(), "older than the newest this machine has seen") {
		t.Fatalf("admitted under a stamp over a CRL older than one taken: %v", err)
	}
	h.stamp(t, now, now)
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err == nil || !strings.Contains(err.Error(), "revoked by the organisation's issuer") {
		t.Fatalf("s's hosted renewal after the issuer's CRL revoked it: %v", err)
	}
	later := now.Add(CRLLife + time.Hour)  // the CRL lapsed: the issuer is off
	h.stamp(t, now, later.Add(-time.Hour)) // the hosted signer's stamp over the issuer's last CRL
	if _, err := h.ver.Check(h.renewKeep(t, c, later.Add(-time.Minute)), nil, orgid.Peer{}, later); err == nil {
		t.Fatal("s's hosted renewal admitted once the CRL revoking it lapsed")
	}
	if _, err := h.ver.Check(h.renewKeep(t, h.a, later.Add(-time.Minute)), nil, orgid.Peer{}, later); err != nil {
		t.Fatalf("a's hosted renewal refused with the issuer off: %v", err)
	}
}

// crl-drops-expired: a hosted issuer's CRL keeps a revoked name's serial
// past its certificate's end (a hosted renewal carries it on; until
// HorizonLife past it, beyond the issuer's own life); a non-hosted issuer's drops it at its end, as before.
func TestHostedIssuerCRLKeepsARevokedSerial(t *testing.T) {
	h := newHostedOrg(t)
	plain := newOrg(t)
	ps, _ := plain.enrol(t, "s", "web")
	at := t0.Add(time.Hour)
	for _, o := range []*org{h.org, plain} {
		if err := o.iss.Revoke("s", at); err != nil {
			t.Fatal(err)
		}
	}
	past := h.s.NotAfter.Add(time.Hour)
	if !crlLists(t, h.org, past, h.s) {
		t.Fatal("the hosted issuer's CRL dropped s's serial at its certificate's end")
	}
	if crlLists(t, plain, past, ps) {
		t.Fatal("a non-hosted issuer's CRL kept an expired serial")
	}
}

// crlLists reports whether o's issuer's CRL at `at` lists c's serial.
func crlLists(t *testing.T, o *org, at time.Time, c *x509.Certificate) bool {
	t.Helper()
	der, err := o.iss.CRL(at)
	if err != nil {
		t.Fatal(err)
	}
	l, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range l.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(c.SerialNumber) == 0 {
			return true
		}
	}
	return false
}
