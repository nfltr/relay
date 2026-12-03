// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// Approve, deny and revoke from a phone at the issuer (nfltr
// docs/design/phone-approve.md; spec/phoneapprove Approve, Revoke,
// RevokeBound, RevokeTakes): an approver key of the service (revoke: also
// the holder's) answers exactly as a named approver's machine key does;
// it requests nothing and is no admin; a revoke of a request lists every grant carrying it, and an
// open one is carried no more; a replayed act, a removed key's, a
// non-approver's are refused. A software P-256 authenticator signs as a
// phone's platform passkey does.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

type phone struct {
	key    *ecdsa.PrivateKey
	person string
}

const (
	phoneRP     = "approve.acme.com"
	phoneOrigin = "https://approve.acme.com"
)

// enrolPhone is the root's approver-key entry for a new passkey of
// person; the issuer takes the log (it sequences it).
func (o *grantOrg) enrolPhone(t *testing.T, person string) phone {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.vlog.sign(t, o.root, orglog.OpApproverKey, orglog.ApproverKey{Key: encKey(t, k.Public()), Person: person, RPID: phoneRP, Origin: phoneOrigin})
	o.holdLog(t)
	return phone{k, person}
}

// holdLog is the issuer taking the member log the verifier holds.
func (o *grantOrg) holdLog(t *testing.T) {
	t.Helper()
	if err := o.iss.TakeMemberLog(o.vlog.log.Lines(), func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// sign is a, of the organisation, void after OrderLife, signed by the
// phone as navigator.credentials.get does on the page (UP, UV).
func (p phone) sign(t *testing.T, o *grantOrg, a GrantAct, at time.Time) GrantRequest {
	t.Helper()
	a.OrgID, a.NotAfter = o.iss.OrgID(), at.Add(OrderLife).UTC()
	body, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(orgid.PasskeyChallenge(body)), "origin": phoneOrigin})
	rp := sha256.Sum256([]byte(phoneRP))
	ad := append(rp[:], 0x05, 0, 0, 0, 0)
	cdh := sha256.Sum256(cd)
	sum := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	id, _ := orglog.KeyID(p.key.Public())
	return GrantRequest{Body: body, Passkey: &orgid.PasskeyAssertion{Key: id, AuthData: ad, ClientData: cd, Sig: sig}}
}

func TestPasskeyDenies(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	alice, carol := o.enrolPhone(t, "alice@acme.com"), o.enrolPhone(t, "carol@acme.com")
	r := o.ask(t, "req-00000001", time.Hour, at)
	for what, a := range map[string]GrantRequest{
		"carol, no approver":   carol.sign(t, o, GrantAct{Act: GrantDeny, ID: r.ID, Digest: r.Digest}, at),
		"a request by passkey": alice.sign(t, o, GrantAct{Act: GrantAsk, ID: "req-00000009", Where: "machine:crm", Service: "web", ForS: 60}, at),
		"over another digest":  alice.sign(t, o, GrantAct{Act: GrantDeny, ID: r.ID, Digest: "00"}, at),
	} {
		if _, err := o.iss.ApplyGrant(a, at); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	deny := alice.sign(t, o, GrantAct{Act: GrantDeny, ID: r.ID, Digest: r.Digest}, at)
	if _, err := o.iss.ApplyGrant(deny, at); err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.ApplyGrant(deny, at); !errors.Is(err, ErrRefused) {
		t.Errorf("a replayed deny: %v", err)
	}
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, at); !errors.Is(err, ErrRefused) {
		t.Errorf("a denied request approved: %v", err)
	}
	// The root removes alice's key: her next deny is refused.
	r2 := o.ask(t, "req-00000002", time.Hour, at)
	id, _ := orglog.KeyID(alice.key.Public())
	o.vlog.sign(t, o.root, orglog.OpApproverKeyRemove, orglog.ApproverKeyRemove{Key: id})
	o.holdLog(t)
	if _, err := o.iss.ApplyGrant(alice.sign(t, o, GrantAct{Act: GrantDeny, ID: r2.ID, Digest: r2.Digest}, at), at); !errors.Is(err, ErrRefused) {
		t.Errorf("a removed key's deny: %v", err)
	}
}

// Approve from a phone (the design's "Approve"; spec/phoneapprove Approve,
// ApproverOnly, RequestedOnly, RemovedBound): the passkey of a person the
// root named approver of the service approves, and the serving machine
// admits the requester by the grant carrying it; a passkey is no admin
// (the owner's own approves nothing it is not named for), never approves
// its person's own request nor another Who than the request's; once the
// root removes the key the serving machine admits nothing by its approval.
func TestPasskeyApproves(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	alice, carol, bob := o.enrolPhone(t, "alice@acme.com"), o.enrolPhone(t, "carol@acme.com"), o.enrolPhone(t, "bob@acme.com")
	owner := o.enrolPhone(t, "owner@example.com")
	takeLog := func() {
		t.Helper()
		if _, err := o.ver.TakeLog(o.vlog.log.Lines()); err != nil {
			t.Fatal(err)
		}
		o.vlog.checkpoint(t, o.ver, o.root)
	}
	takeLog()
	r := o.ask(t, "req-00000001", time.Hour, at)
	approve := func(p phone, who string) GrantRequest {
		return p.sign(t, o, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest, Who: who, Where: r.Where, Service: r.Service, Until: at.Add(time.Hour)}, at)
	}
	for what, a := range map[string]GrantRequest{
		"carol, no approver":      approve(carol, r.Who),
		"the owner's passkey":     approve(owner, r.Who),
		"the requester's passkey": approve(bob, r.Who),
		"another Who":             approve(alice, "person:carol@acme.com"),
	} {
		if _, err := o.iss.ApplyGrant(a, at); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	g, err := o.iss.ApplyGrant(approve(alice, r.Who), at)
	if err != nil {
		t.Fatal(err)
	}
	gc := o.grantCert(t, g.Serial, at)
	if _, err := o.admit(t, o.bob, gc, "web", at); err != nil {
		t.Fatalf("the grant a passkey approved: %v", err)
	}
	if _, err := o.admit(t, o.carol, gc, "web", at); err == nil {
		t.Error("carol admitted by bob's grant")
	}
	id, _ := orglog.KeyID(alice.key.Public())
	o.vlog.sign(t, o.root, orglog.OpApproverKeyRemove, orglog.ApproverKeyRemove{Key: id})
	takeLog()
	if _, err := o.admit(t, o.bob, gc, "web", at); err == nil {
		t.Error("a removed passkey's approval admitted")
	}
}

// Revoke by request, both orders of the approve/revoke race, by an
// approver's or the holder's passkey; the serving machine refuses the
// grant once it takes the next CRL.
func TestPasskeyRevokesRequest(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	alice, carol := o.enrolPhone(t, "alice@acme.com"), o.enrolPhone(t, "carol@acme.com")
	// Approve, then revoke: the grant's serial is listed, the session refused.
	r := o.ask(t, "req-00000001", time.Hour, at)
	g, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, at)
	if err != nil {
		t.Fatal(err)
	}
	gc := o.grantCert(t, g.Serial, at)
	if _, err := o.admit(t, o.bob, gc, "web", at); err != nil {
		t.Fatalf("the grant before its revoke: %v", err)
	}
	if _, err := o.iss.ApplyGrant(carol.sign(t, o, GrantAct{Act: GrantRevoke, ID: r.ID}, at), at); !errors.Is(err, ErrRefused) {
		t.Errorf("carol, neither approver nor holder, revoked: %v", err)
	}
	rv := alice.sign(t, o, GrantAct{Act: GrantRevoke, ID: r.ID}, at)
	if _, err := o.iss.ApplyGrant(rv, at); err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.ApplyGrant(rv, at); !errors.Is(err, ErrRefused) {
		t.Errorf("a replayed revoke: %v", err)
	}
	o.takeCRL(t, at)
	if _, err := o.admit(t, o.bob, gc, "web", at); err == nil {
		t.Error("a revoked request's grant admitted after the next CRL")
	}
	// Revoke, then approve: the request is carried no more.
	r2 := o.ask(t, "req-00000002", time.Hour, at)
	if _, err := o.iss.ApplyGrant(alice.sign(t, o, GrantAct{Act: GrantRevoke, ID: r2.ID}, at), at); err != nil {
		t.Fatal(err)
	}
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r2.ID, Digest: r2.Digest}, at); !errors.Is(err, ErrRefused) {
		t.Errorf("a revoked request carried: %v", err)
	}
	// The holder's own passkey revokes its grant.
	bob := o.enrolPhone(t, "bob@acme.com")
	r3 := o.ask(t, "req-00000003", time.Hour, at)
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r3.ID, Digest: r3.Digest}, at); err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.ApplyGrant(bob.sign(t, o, GrantAct{Act: GrantRevoke, ID: r3.ID}, at), at); err != nil {
		t.Fatalf("the holder's revoke: %v", err)
	}
	if st := o.status(t, at); len(st.Grants) != 0 {
		t.Errorf("grants in force after their requests' revokes: %+v", st.Grants)
	}
}

// A request's revoke survives the issuer's restart: its log replays it.
func TestRequestRevokeReplayed(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	r := o.ask(t, "req-00000001", time.Hour, at)
	g, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: r.ID}, at); err != nil {
		t.Fatal(err)
	}
	i2, err := Open(o.lines, o.iss.key, o.sink)
	if err != nil {
		t.Fatal(err)
	}
	gs := i2.grants
	if rec := gs.issued[g.Serial]; rec == nil || !rec.revoked {
		t.Fatalf("the replayed log: grant %s not revoked (%+v)", g.Serial, rec)
	}
}

// A request id that names an issued grant, or an id used before, is
// refused, so a revoke by id names one thing; a request's revoke ends its
// grant.
func TestRequestIDNeverNamesAGrant(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	r1 := o.ask(t, "req-00000001", time.Hour, at)
	g1, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r1.ID, Digest: r1.Digest}, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{g1.Serial, r1.ID} {
		_, err := o.act(t, &o.bob, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: "web", ForS: 3600, Reason: "INC-1"}, at)
		wantRefused(t, err, "the request id is not a new one")
	}
	gc1 := o.grantCert(t, g1.Serial, at)
	if _, err := o.admit(t, o.bob, gc1, "web", at); err != nil {
		t.Fatalf("the grant before its revoke: %v", err)
	}
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: r1.ID}, at); err != nil {
		t.Fatal(err)
	}
	o.takeCRL(t, at)
	if _, err := o.admit(t, o.bob, gc1, "web", at); err == nil {
		t.Errorf("request %s revoked, yet its grant %s is still admitted after the next CRL", r1.ID, g1.Serial)
	}
}
