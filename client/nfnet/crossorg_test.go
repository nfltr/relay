// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"crypto/x509"
	"net/url"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// A dial to the machine and service a customer's grant names carries the
// customer's organisation id in the open (pb.TCPData.Org), so the relay
// resolves the name in the customer's account; every other dial of the
// same machine carries none and stays in its own account (relay-server
// spec/Reach.tla CrossDialNamesOrg, mutant xorg-bare-name).
func TestCrossDialCarriesTheOrganisationOfTheHeldGrant(t *testing.T) {
	r := newDataRelay(t, true)
	cust, vend := r.org.o, newTestOrg(t)
	eng := vend.machine(t, "eng", "db")
	leaf := must(eng.Certificate()).Leaf
	now := time.Now()
	grant := cust.mint(&x509.Certificate{SerialNumber: cust.serial(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{orgid.GrantURI(cust.orgID, orgid.Grant{Request: "r-1", Who: "person:eng@vendor.example", Where: "machine:web", Service: "pg", By: "ana@example.com", VOrg: "v"})}},
		cust.iss, leaf.PublicKey, cust.issKey)
	ver := must(orgid.NewVerifier(cust.root, cust.rec, orgid.Fingerprint(cust.root), orgid.Fingerprint(cust.rec)))
	ver.Foreign()
	ok(eng.TakeCrossOrg(cust.orgID, ver, cust.iss, []*x509.Certificate{grant}))
	cfg := r.config(true)
	cfg.Org = eng
	d := dialer(t, cfg)
	for _, c := range []struct {
		t    Target
		want string
	}{
		{Target{Kind: NameTarget, Where: "web", Service: "pg"}, cust.orgID},           // the grant's machine and service
		{Target{Kind: NameTarget, Where: "web", Service: "echo"}, ""},                 // another service: no grant, a bare name
		{Target{Kind: NameTarget, Where: "eve", Service: "pg"}, ""},                   // another machine
		{Target{Kind: GroupTarget, Group: "web", Service: "pg"}, ""},                  // a group: a grant names one machine
		{Target{Kind: MachineTarget, Machine: "web", Agent: "pg", Service: "pg"}, ""}, // an agent this machine listed: its own account's
	} {
		for len(r.opens) > 0 { // an earlier dial's later opens
			<-r.opens
		}
		if conn, err := dial(t, d, c.t, DialOptions{}); err == nil {
			_ = conn.Close()
		}
		select {
		case open := <-r.opens:
			if open.GetOrg() != c.want {
				t.Errorf("open of %s carries organisation %q, want %q", c.t, open.GetOrg(), c.want)
			}
			// A session into another account is relayed only (the relay
			// gives another account neither the direct paths' control
			// session nor a re-attach, so its cut stream is its end at
			// once); every other session keeps the mode asked.
			if got := sessionDirect(eng, c.t, DirectOn); (got == DirectOff) != (c.want != "") {
				t.Errorf("session to %s: direct mode %v, organisation %q", c.t, got, c.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no open of %s reached the relay", c.t)
		}
	}
}
