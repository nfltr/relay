// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// A phone app's approver key (Fable option C; nfltr spec/phoneapprove
// ScopedOnly, RemovedBound): the root delegates it for named places; it
// signs the act's challenge itself (Android Keystore SHA256withECDSA), and
// a serving machine admits its approval only inside that scope.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"testing"

	"github.com/nfltr/relay/client/orglog"
)

// appSign is what a phone app's Approver screen sends: SHA256withECDSA
// over GrantActPrefix and body, no WebAuthn assertion.
func appSign(t testing.TB, p *softPasskey, body []byte) SignedAct {
	t.Helper()
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, PasskeyChallenge(body))
	check(t, err)
	return SignedAct{Body: body, Passkey: &PasskeyAssertion{Key: p.id(t), Sig: sig}}
}

func enrolApp(t testing.TB, l *memberLog, p *softPasskey, scope ...string) {
	t.Helper()
	k, err := orglog.EncodeKey(p.key.Public())
	check(t, err)
	l.sign(l.o.rootKey, orglog.OpApproverKey, orglog.ApproverKey{Key: k, Person: "ana@acme.com", Scope: scope})
}

func TestAppKeyApprovalScoped(t *testing.T) {
	g := newGrantOrg(t)
	p, narrow := newSoftPasskey(t), newSoftPasskey(t)
	enrolApp(t, g.l, p, "machine:db-1/pg")
	enrolApp(t, g.l, narrow, "machine:db-1/ssh")
	_, err := g.l.take(g.o.ver)
	check(t, err)
	req := testRequest(g.o.orgID, "", "")
	body := mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: GrantApproveAct, ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg",
		Until: g.until, NotAfter: g.until, Digest: digestOf(req)})
	carried := func(sa SignedAct) []byte { return withRequest(t, mustJSON(t, sa), req, g.bob) }
	if err := g.admit(t, carried(appSign(t, p, body))); err != nil {
		t.Fatalf("the app key's approval in its scope: %v", err)
	}
	wrapped := p.sign(t, body, nil) // a WebAuthn assertion by an app key
	bad := appSign(t, p, body)
	bad.Passkey.Sig[len(bad.Passkey.Sig)-1] ^= 1
	for what, sa := range map[string]SignedAct{
		"out of its scope (out-of-scope)":     appSign(t, narrow, body),
		"an app key's WebAuthn assertion":     wrapped,
		"a signature over another body":       bad,
		"a key the log never bound (unbound)": appSign(t, newSoftPasskey(t), body),
	} {
		if err := g.admit(t, carried(sa)); err == nil {
			t.Errorf("%s: admitted", what)
		}
	}
	g.l.sign(g.o.rootKey, orglog.OpApproverKeyRemove, orglog.ApproverKeyRemove{Key: p.id(t)})
	_, err = g.l.take(g.o.ver)
	check(t, err)
	if err := g.admit(t, carried(appSign(t, p, body))); err == nil {
		t.Error("a removed app key's approval admitted (revoked approver)")
	}
}
