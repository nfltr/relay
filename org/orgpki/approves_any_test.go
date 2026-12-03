// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// grantAct is a by key (cert) signed and applied at the issuer.
func grantAct(t *testing.T, iss *Issuer, a GrantAct, key crypto.Signer, cert *x509.Certificate, at time.Time) (GrantRequest, GrantAnswer, error) {
	t.Helper()
	a.OrgID = iss.OrgID()
	r, err := SignGrant(a, key, cert.Raw, at)
	if err != nil {
		t.Fatal(err)
	}
	ans, err := iss.ApplyGrant(r, at)
	return r, ans, err
}

// Grant.tla AnyApprovers at the issuer (lane ADMINANY2; found live on
// nfltr.xyz: the owner's machine, enrolled before people, was refused as
// "\"\" is not an approver"): the issuer takes the approver from the
// member log it sequences; an admin the root delegated (the owner's own
// machine is one) approves a request no one named them for; a member named
// for nothing, or a server the log files under the owner, is still refused.
func TestOwnerOrAdminApprovesAnyAtTheIssuer(t *testing.T) {
	o := newLogOrg(t)
	at := t0.Add(time.Minute)
	desk, deskKey, err := o.redeem(t, o.code(t, o.owner, "db"), "desk")
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "bob@acme.com"})
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "carol@acme.com"})
	bob, bobKey, err := o.redeem(t, o.code(t, "bob@acme.com", "web"), "bob-mac")
	if err != nil {
		t.Fatal(err)
	}
	carol, carolKey, err := o.redeem(t, o.code(t, "carol@acme.com", "web"), "carol-mac")
	if err != nil {
		t.Fatal(err)
	}
	ask := func(id string) string {
		t.Helper()
		r, _, err := grantAct(t, o.iss, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: "web", ForS: 3600}, bobKey, bob, at)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(r.Body)
		return hex.EncodeToString(sum[:])
	}

	d := ask("req-00000001")
	if _, _, err := grantAct(t, o.iss, GrantAct{Act: GrantApprove, ID: "req-00000001", Digest: d}, carolKey, carol, at); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "carol@acme.com") {
		t.Fatalf("a member named for nothing: %v, want refused naming carol@acme.com", err)
	}
	if _, _, err := grantAct(t, o.iss, GrantAct{Act: GrantApprove, ID: "req-00000001", Digest: d}, deskKey, desk, at); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), o.owner) {
		t.Fatalf("a server of the owner, no admin: %v, want refused naming %s", err, o.owner)
	}
	o.must(t, o.root, orglog.OpDelegate, orglog.Delegate{Key: encKey(t, desk.PublicKey), Person: o.owner, Machine: "desk"}) // nfltr org init: the owner's own machine is an admin
	_, g, err := grantAct(t, o.iss, GrantAct{Act: GrantApprove, ID: "req-00000001", Digest: d}, deskKey, desk, at)
	if err != nil || g.Serial == "" {
		t.Fatalf("the owner's machine's approval: %+v %v", g, err)
	}
	if _, _, err := grantAct(t, o.iss, GrantAct{Act: GrantRevoke, ID: g.Serial}, carolKey, carol, at); !errors.Is(err, ErrRefused) {
		t.Fatalf("a member named for nothing revokes: %v, want refused", err)
	}
	if _, _, err := grantAct(t, o.iss, GrantAct{Act: GrantRevoke, ID: g.Serial}, deskKey, desk, at); err != nil {
		t.Fatalf("the owner's machine revokes: %v", err)
	}

	o.must(t, o.root, orglog.OpDelegate, orglog.Delegate{Key: encKey(t, carol.PublicKey), Person: "carol@acme.com", Machine: "carol-mac"})
	d = ask("req-00000002")
	if _, a, err := grantAct(t, o.iss, GrantAct{Act: GrantApprove, ID: "req-00000002", Digest: d}, carolKey, carol, at); err != nil || a.Serial == "" {
		t.Fatalf("an admin's approval: %+v %v", a, err)
	}
}

// An issuer holding no member log (an organisation from before lane RH3)
// names what to run for a machine of no person, never "".
func TestPersonlessApproverIsToldWhatToRun(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	r := o.ask(t, "req-00000001", time.Hour, at)
	_, err := o.act(t, &o.crm, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, at)
	if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), `""`) || !strings.Contains(err.Error(), "nfltr org init") {
		t.Fatalf("crm (no person) approves: %v, want refused naming nfltr org init", err)
	}
}

// Lane VENDORFIX (found on v2.1.105: the root's machine approved a
// vendor's request, the issuer answered "approved", and the serving
// machine refused the grant): an admin approves any member's request, but
// a request of another organisation only when the root named its person
// for the service, which is all a serving machine admits
// (client/orgid crossSigner, CrossGrant.tla CustomerOnly, mutant
// approver-any-service). The issuer refuses the admin's approval and says
// what to run; once named, the same machine's approval signs the grant.
func TestAdminNotNamedDoesNotApproveAnotherOrganisationsRequest(t *testing.T) {
	o := newLogOrg(t)
	vendor := newGrantOrg(t)
	eng := vendor.member(t, "eng-mac", "dan@vendor.example", "web")
	at := t0.Add(time.Minute)
	desk, deskKey, err := o.redeem(t, o.code(t, o.owner, "db"), "desk")
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpDelegate, orglog.Delegate{Key: encKey(t, desk.PublicKey), Person: o.owner, Machine: "desk"}) // nfltr org init: the owner's own machine is an admin
	r, _, err := grantAct(t, o.iss, GrantAct{Act: GrantAsk, ID: "xreq-0001", Where: "machine:crm", Service: "web", ForS: 3600,
		VOrg: vendor.vlog.org, Genesis: string(vendor.vlog.log.Lines()[0])}, eng.key, eng.cert, at)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(r.Body)
	approval := GrantAct{Act: GrantApprove, ID: "xreq-0001", Digest: hex.EncodeToString(sum[:]), Who: "person:dan@vendor.example", Where: "machine:crm", Service: "web",
		VOrg: vendor.vlog.org, At: at, NB: at, Until: at.Add(30 * time.Minute), Rec: orgid.RecSessions}
	_, _, err = grantAct(t, o.iss, approval, deskKey, desk, at)
	if want := "nfltr access approvers crm/web " + o.owner; !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), want) {
		t.Fatalf("an admin's approval of another organisation's request: %v, want refused naming %q", err, want)
	}
	sp, err := SignPolicy(o.root, orgid.Policy{OrgID: o.iss.OrgID(), Number: 1, Approvers: []orgid.Approver{{Where: "machine:crm", Service: "web", People: []string{o.owner}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.TakePolicy(sp, at); err != nil {
		t.Fatal(err)
	}
	if _, g, err := grantAct(t, o.iss, approval, deskKey, desk, at); err != nil || g.Serial == "" {
		t.Fatalf("the named approver's approval of the same request: %+v %v", g, err)
	}
}
