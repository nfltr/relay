// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/x509"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// A direct grant (spec/proverif/approvedirect.pv): alice signs bob's
// grant herself, the issuer never sees it, and crm admits bob by it. A
// revoke of the request through the issuer, after the request's void, is
// the hosted list's fallback: the CRL lists the grant's DirectSerial and
// crm refuses it from then on.
func TestDirectGrantRevokedOnTheList(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	req, err := SignGrant(GrantAct{OrgID: o.iss.OrgID(), Act: GrantAsk, ID: "req-00000001", Where: "machine:crm", Service: "web", ForS: 7200}, o.bob.key, o.bob.cert.Raw, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.ApplyGrant(req, at); err != nil {
		t.Fatal(err)
	}
	r := o.status(t, at).Requests[0]
	bk, err := orglog.KeyID(o.bob.cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	a := GrantAct{OrgID: o.iss.OrgID(), Act: GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service,
		Key: bk, NB: at, Until: at.Add(2 * time.Hour)}
	sa, err := SignGrant(a, o.alice.key, o.alice.cert.Raw, at)
	if err != nil {
		t.Fatal(err)
	}
	sa.Req, _ = json.Marshal(req)
	raw, _ := json.Marshal(sa)
	carrier, err := orgid.DirectCarrier(raw, o.bob.cert, o.bob.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.admit(t, o.bob, carrier, "web", at); err != nil {
		t.Fatalf("alice's direct grant: %v", err)
	}
	soon := at.Add(time.Minute)
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: r.ID}, soon); err != nil {
		t.Fatalf("alice's revoke of the request her direct grant answers: %v", err)
	}
	der, err := o.iss.CRL(soon)
	if err != nil {
		t.Fatal(err)
	}
	if !lists(der, orgid.DirectSerial(o.iss.OrgID(), r.ID)) {
		t.Fatal("the CRL does not list the direct grant")
	}
	if err := o.ver.TakeCRL(der, o.iss.Cert(), soon); err != nil {
		t.Fatal(err)
	}
	if _, err := o.admit(t, o.bob, carrier, "web", soon); err == nil {
		t.Fatal("a direct grant on the list admitted")
	}
}

// A request void unanswered may still have a direct grant running (until
// its void plus its duration): the owner's revoke of it is listed.
func TestDirectGrantOfAVoidRequestRevoked(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	r := o.ask(t, "req-00000001", 2*time.Hour, at)
	late := at.Add(OrderLife + time.Minute)
	if _, err := o.act(t, nil, GrantAct{Act: GrantRevoke, ID: r.ID}, late); err != nil {
		t.Fatalf("the owner's revoke of a void request: %v", err)
	}
	der, err := o.iss.CRL(late)
	if err != nil {
		t.Fatal(err)
	}
	if !lists(der, orgid.DirectSerial(o.iss.OrgID(), r.ID)) {
		t.Fatal("the CRL does not list the direct grant")
	}
	if der, _ := o.iss.CRL(at.Add(OrderLife + 2*time.Hour)); lists(der, orgid.DirectSerial(o.iss.OrgID(), r.ID)) {
		t.Fatal("listed past the latest end of any grant of the request")
	}
}

func lists(der []byte, sn *big.Int) bool {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return false
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(sn) == 0 {
			return true
		}
	}
	return false
}

// nfltr access revoke GRANT names the serial the issuer printed for an
// approval it also carried; the requester's own carrier of the direct
// grant has another serial (DirectSerial). A revoke of that serial lists
// the direct grant too (spec/crossgrant mutant revoke-undelivered: the
// CRL listed only the carrier, and the vendor's direct grant ran on).
func TestDirectGrantRevokedBySerialOnTheList(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	r := o.ask(t, "req-00000001", time.Hour, at)
	ans, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, at)
	if err != nil || ans.Serial == "" {
		t.Fatalf("alice's approval through the issuer: %v %+v", err, ans)
	}
	soon := at.Add(time.Minute)
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: ans.Serial}, soon); err != nil {
		t.Fatalf("alice's revoke of grant %s: %v", ans.Serial, err)
	}
	der, err := o.iss.CRL(soon)
	if err != nil {
		t.Fatal(err)
	}
	if !lists(der, orgid.DirectSerial(o.iss.OrgID(), r.ID)) {
		t.Fatal("a revoke of the grant's serial does not list the direct grant of its request")
	}
}
