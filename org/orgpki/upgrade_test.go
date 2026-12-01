// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// An organisation made before lane RH3 moves to the member log (upgrade.go;
// lane RH6).

import (
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// TestRosterLogCarriesTheLiveMembers: an issuer with no member log (an
// organisation made before lane RH3, its machines enrolled by tokens) is
// refused by a verifier with the fix named; the root's RosterLog of the
// issuer's roster (every live name, the key of its newest leaf, its person
// and groups) is appended as the log, after which the verifier admits
// those leaves and the issuer renews their keys; a revoked name is not
// carried.
func TestRosterLogCarriesTheLiveMembers(t *testing.T) {
	o := newOrg(t)
	ver := o.ver
	o.ver = nil // enrol by token as before RH3: no log anywhere
	web, webKey := o.enrol(t, "web-1", "web")
	db, _ := o.enrol(t, "db-1", "db")
	gone, _ := o.enrol(t, "old-1", "web")
	o.ver = ver
	if err := o.iss.Revoke("old-1", t0); err != nil {
		t.Fatal(err)
	}
	o.takeCRL(t, t0)
	if _, err := o.ver.Check(web, o.iss.Cert(), orgid.Peer{}, t0); err == nil || !strings.Contains(err.Error(), orgid.StartLogCommand) {
		t.Fatalf("no log: %v, want the fix %q named", err, orgid.StartLogCommand)
	}

	r := o.iss.Roster(t0)
	var names []string
	for _, m := range r {
		names = append(names, m.Machine)
		if m.Key == "" {
			t.Fatalf("%s: no key recorded", m.Machine)
		}
	}
	if !slices.Equal(names, []string{"db-1", "web-1"}) {
		t.Fatalf("roster %v, want db-1 web-1 (old-1 revoked)", names)
	}

	kept := 0
	if err := o.iss.TakeMemberLog(nil, func([]byte) error { kept++; return nil }); err != nil {
		t.Fatal(err)
	}
	lines, err := RosterLog(o.root, o.iss.OrgID(), "org", [2]crypto.PublicKey{o.rec.Public(), newKey(t).Public()}, r, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if a, err := o.iss.AppendLog(l, t0); err != nil || !a.Appended {
			t.Fatalf("append: %v %+v", err, a)
		}
	}
	if kept != len(lines) {
		t.Fatalf("the sink kept %d of %d lines", kept, len(lines))
	}
	if _, err := o.ver.TakeLog(o.iss.MemberLog()); err != nil {
		t.Fatal(err)
	}
	l, err := PinMemberLog(o.root.Public(), o.iss.MemberLog())
	if err != nil {
		t.Fatal(err)
	}
	(&verLog{log: l}).checkpoint(t, o.ver, o.root)
	for _, c := range []*x509.Certificate{web, db} {
		if _, err := o.ver.Check(c, o.iss.Cert(), orgid.Peer{}, t0); err != nil {
			t.Fatalf("%s after the upgrade: %v", c.Subject.CommonName, err)
		}
	}
	if _, err := o.ver.Check(gone, o.iss.Cert(), orgid.Peer{}, t0); err == nil {
		t.Fatal("a revoked name was carried into the log")
	}
	if _, ok := l.State().Admits(keyID(t, gone.PublicKey)); ok {
		t.Fatal("the log admits the revoked name's key")
	}

	// The issuer renews the logged key, never a new one.
	if _, err := o.iss.Renew(NewRenewRequest(web.Raw, webKey, csr(t, newKey(t), "web-1")), t0.Add(time.Hour)); err == nil {
		t.Fatal("a renewal into a new key was certified under the log")
	}
	if _, err := o.iss.Renew(NewRenewRequest(web.Raw, webKey, csr(t, webKey, "web-1")), t0.Add(time.Hour)); err != nil {
		t.Fatalf("renewal of the logged key: %v", err)
	}

	if o.iss.Roster(t0)[1].Key != encKey(t, webKey.Public()) {
		t.Fatal("the roster lost web-1's key at its renewal")
	}
}

// TestRosterNamesAnUnknownKey: a live name whose newest leaf an issuer
// older than lane RH6 signed has no recorded key: Roster lists it with
// none and RosterLog refuses, naming it (it renews within MachineLife).
func TestRosterNamesAnUnknownKey(t *testing.T) {
	r := []RosterMachine{{Machine: "web-1", Groups: []string{"web"}}}
	o := newOrg(t)
	_, err := RosterLog(o.root, o.iss.OrgID(), "org", [2]crypto.PublicKey{o.rec.Public(), ed25519.PublicKey(make([]byte, 32))}, r, t0)
	if err == nil || !strings.Contains(err.Error(), "web-1") {
		t.Fatalf("got %v, want web-1 named", err)
	}
}
