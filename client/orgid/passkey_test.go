// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// VerifyPasskeyAct (nfltr docs/design/phone-approve.md, WebAuthn Level 2
// section 7.2): a software P-256 authenticator signs as a phone's
// platform passkey does; each row changes one field of the honest
// assertion and requires a refusal.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// softPasskey is a software WebAuthn authenticator: one ES256 credential
// for rpID, used on origin.
type softPasskey struct {
	key          *ecdsa.PrivateKey
	rpID, origin string
}

func newSoftPasskey(t testing.TB) *softPasskey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	return &softPasskey{key: k, rpID: "approve.acme.com", origin: "https://approve.acme.com"}
}

func (p *softPasskey) id(t testing.TB) string {
	id, err := orglog.KeyID(p.key.Public())
	check(t, err)
	return id
}

// assertion is what navigator.credentials.get returns for challenge on
// the page, as clientDataJSON's fields and authenticatorData's flags say;
// edit changes them before signing.
type assertion struct {
	typ, challenge, origin string
	crossOrigin            bool
	rpID                   string
	flags                  byte
}

func (p *softPasskey) sign(t testing.TB, body []byte, edit func(*assertion)) SignedAct {
	t.Helper()
	a := assertion{typ: "webauthn.get", challenge: base64.RawURLEncoding.EncodeToString(PasskeyChallenge(body)), origin: p.origin,
		rpID: p.rpID, flags: flagUP | flagUV}
	if edit != nil {
		edit(&a)
	}
	cd, err := json.Marshal(map[string]any{"type": a.typ, "challenge": a.challenge, "origin": a.origin, "crossOrigin": a.crossOrigin})
	check(t, err)
	rp := sha256.Sum256([]byte(a.rpID))
	ad := append(rp[:], a.flags, 0, 0, 0, 0) // signCount 0, as synced passkeys report
	cdh := sha256.Sum256(cd)
	sum := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, sum[:])
	check(t, err)
	return SignedAct{Body: body, Passkey: &PasskeyAssertion{Key: p.id(t), AuthData: ad, ClientData: cd, Sig: sig}}
}

// enrol is the root's approver-key entry for p, ana's.
func (p *softPasskey) enrol(t testing.TB, l *memberLog) {
	t.Helper()
	k, err := orglog.EncodeKey(p.key.Public())
	check(t, err)
	l.sign(l.o.rootKey, orglog.OpApproverKey, orglog.ApproverKey{Key: k, Person: "ana@acme.com", RPID: p.rpID, Origin: p.origin})
}

func TestPasskeyActVerified(t *testing.T) {
	g := newGrantOrg(t)
	p := newSoftPasskey(t)
	p.enrol(t, g.l)
	body := mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: "deny", ID: "r-12345678", Digest: digestOf(testRequest(g.o.orgID, "", ""))})
	if k, err := VerifyPasskeyAct(g.l.log.State(), p.sign(t, body, nil)); err != nil || k.Person != "ana@acme.com" {
		t.Fatalf("the honest act: %+v, %v", k, err)
	}
	other := mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: "deny", ID: "r-87654321"})
	signIn := sha256.Sum256([]byte("a sign-in challenge"))
	stranger := newSoftPasskey(t)
	for what, sa := range map[string]SignedAct{
		"type webauthn.create":      p.sign(t, body, func(a *assertion) { a.typ = "webauthn.create" }),
		"another act's challenge":   p.sign(t, body, func(a *assertion) { a.challenge = base64.RawURLEncoding.EncodeToString(PasskeyChallenge(other)) }),
		"a non-grant challenge":     p.sign(t, body, func(a *assertion) { a.challenge = base64.RawURLEncoding.EncodeToString(signIn[:]) }),
		"a padded challenge":        p.sign(t, body, func(a *assertion) { a.challenge = base64.URLEncoding.EncodeToString(PasskeyChallenge(body)) }),
		"another origin":            p.sign(t, body, func(a *assertion) { a.origin = "https://nfltr.xyz" }),
		"cross-origin":              p.sign(t, body, func(a *assertion) { a.crossOrigin = true }),
		"another RP id":             p.sign(t, body, func(a *assertion) { a.rpID = "nfltr.xyz" }),
		"user not present":          p.sign(t, body, func(a *assertion) { a.flags = flagUV }),
		"user not verified":         p.sign(t, body, func(a *assertion) { a.flags = flagUP }),
		"a key the log never bound": stranger.sign(t, body, nil),
		"the body swapped": func() SignedAct {
			sa := p.sign(t, body, nil)
			sa.Body = other
			return sa
		}(),
		"the signature of another key": func() SignedAct {
			sa := p.sign(t, body, nil)
			sa.Passkey.Sig = stranger.sign(t, body, nil).Passkey.Sig
			return sa
		}(),
		"short authenticator data": func() SignedAct {
			sa := p.sign(t, body, nil)
			sa.Passkey.AuthData = sa.Passkey.AuthData[:33]
			return sa
		}(),
		"a machine signature beside it": func() SignedAct {
			sa := p.sign(t, body, nil)
			sa.Sig = []byte{1}
			return sa
		}(),
	} {
		if _, err := VerifyPasskeyAct(g.l.log.State(), sa); err == nil {
			t.Errorf("%s: verified", what)
		}
	}
	// The root removes the key; then, with another key, the person.
	g.l.sign(g.o.rootKey, orglog.OpApproverKeyRemove, orglog.ApproverKeyRemove{Key: p.id(t)})
	if _, err := VerifyPasskeyAct(g.l.log.State(), p.sign(t, body, nil)); err == nil || !strings.Contains(err.Error(), "no approver key") {
		t.Errorf("a removed key's act: %v", err)
	}
	q := newSoftPasskey(t)
	q.enrol(t, g.l)
	if _, err := VerifyPasskeyAct(g.l.log.State(), q.sign(t, body, nil)); err != nil {
		t.Fatal(err)
	}
	g.l.sign(g.o.rootKey, orglog.OpPersonRemove, orglog.PersonRemove{Email: "ana@acme.com"})
	if _, err := VerifyPasskeyAct(g.l.log.State(), q.sign(t, body, nil)); err == nil {
		t.Error("a removed person's key's act verified")
	}
}

// An approval a passkey signs admits as a machine key's does (nfltr
// spec/phoneapprove Approve, RootChained, ApproverOnly, RemovedBound): by
// an approver key the log binds to a person the root named approver of
// the service, over the request the session's key signed; not on another
// origin, not by a key the log never bound, not for the person's own
// request, and no more once the log removes the key.
func TestPasskeyApprovalAdmitted(t *testing.T) {
	g := newGrantOrg(t)
	p, stranger := newSoftPasskey(t), newSoftPasskey(t)
	p.enrol(t, g.l)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	req := testRequest(g.o.orgID, "", "")
	body := mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: GrantApproveAct, ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg",
		Until: g.until, NotAfter: g.until, Digest: digestOf(req)})
	carried := func(sa SignedAct) []byte { return withRequest(t, mustJSON(t, sa), req, g.bob) }
	if err := g.admit(t, carried(p.sign(t, body, nil))); err != nil {
		t.Fatalf("the passkey's approval: %v", err)
	}
	other := mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: GrantApproveAct, ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg",
		Until: g.until.Add(time.Minute), NotAfter: g.until, Digest: digestOf(req)})
	swapped := p.sign(t, body, nil)
	swapped.Body = other
	for what, sa := range map[string]SignedAct{
		"signed on another origin":  p.sign(t, body, func(a *assertion) { a.origin = "https://nfltr.xyz" }),
		"a key the log never bound": stranger.sign(t, body, nil),
		"another body than signed":  swapped,
	} {
		if err := g.admit(t, carried(sa)); err == nil {
			t.Errorf("%s: admitted", what)
		}
	}
	g.l.sign(g.o.rootKey, orglog.OpApproverKeyRemove, orglog.ApproverKeyRemove{Key: p.id(t)})
	_, err = g.l.take(g.o.ver)
	check(t, err)
	if err := g.admit(t, carried(p.sign(t, body, nil))); err == nil {
		t.Error("a removed passkey's approval admitted")
	}
}

func FuzzVerifyPasskeyAct(f *testing.F) {
	g := newGrantOrg(f)
	p := newSoftPasskey(f)
	p.enrol(f, g.l)
	st := g.l.log.State()
	body := []byte(`{"org_id":"o","act":"deny","id":"r-12345678"}`)
	sa := p.sign(f, body, nil)
	f.Add(sa.Passkey.ClientData, sa.Passkey.AuthData, sa.Passkey.Sig)
	f.Add([]byte(`{"type":"webauthn.get"}`), []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, cd, ad, sig []byte) {
		x := SignedAct{Body: body, Passkey: &PasskeyAssertion{Key: p.id(t), AuthData: ad, ClientData: cd, Sig: sig}}
		_, _ = VerifyPasskeyAct(st, x)
	})
}
