// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// A phone app's approver key at the issuer (Fable option C; nfltr
// spec/phoneapprove ScopedOnly, SingleUse): the root delegates it for
// named places; it signs the act's challenge with ECDSA itself (a
// phone app's Approver screen); the issuer takes its approve, deny and
// revoke only for a request or grant inside that scope, and a request
// once.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

type appKey struct{ key *ecdsa.PrivateKey }

func (o *grantOrg) enrolApp(t *testing.T, person string, scope ...string) appKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.vlog.sign(t, o.root, orglog.OpApproverKey, orglog.ApproverKey{Key: encKey(t, k.Public()), Person: person, Scope: scope})
	o.holdLog(t)
	return appKey{k}
}

func (p appKey) sign(t *testing.T, o *grantOrg, a GrantAct, at time.Time) GrantRequest {
	t.Helper()
	a.OrgID, a.NotAfter = o.iss.OrgID(), at.Add(OrderLife).UTC()
	body, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, orgid.PasskeyChallenge(body))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := orglog.KeyID(p.key.Public())
	return GrantRequest{Body: body, Passkey: &orgid.PasskeyAssertion{Key: id, Sig: sig}}
}

func TestAppKeyScoped(t *testing.T) {
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	r := o.ask(t, "req-00000001", time.Hour, at)
	place := r.Where + "/" + r.Service
	in, out := o.enrolApp(t, "alice@acme.com", place), o.enrolApp(t, "alice@acme.com", r.Where+"/other")
	approve := GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service, Until: at.Add(time.Hour)}
	for what, a := range map[string]GrantRequest{
		"an approval out of scope": out.sign(t, o, approve, at),
		"a deny out of scope":      out.sign(t, o, GrantAct{Act: GrantDeny, ID: r.ID, Digest: r.Digest}, at),
		"a revoke out of scope":    out.sign(t, o, GrantAct{Act: GrantRevoke, ID: r.ID}, at),
	} {
		if _, err := o.iss.ApplyGrant(a, at); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "--scope") {
			t.Errorf("%s: %v, want a refusal naming --scope", what, err)
		}
	}
	ans, err := o.iss.ApplyGrant(in.sign(t, o, approve, at), at)
	if err != nil || ans.Serial == "" {
		t.Fatalf("an approval in scope: %+v %v", ans, err)
	}
	if _, err := o.iss.ApplyGrant(in.sign(t, o, approve, at), at); !errors.Is(err, ErrRefused) {
		t.Errorf("a request approved twice (single-use): %v", err)
	}
	if _, err := o.iss.ApplyGrant(out.sign(t, o, GrantAct{Act: GrantRevoke, ID: ans.Serial}, at), at); !errors.Is(err, ErrRefused) {
		t.Errorf("a grant revoked out of scope: %v", err)
	}
	if _, err := o.iss.ApplyGrant(in.sign(t, o, GrantAct{Act: GrantRevoke, ID: ans.Serial}, at), at); err != nil {
		t.Errorf("a grant revoked in scope: %v", err)
	}
}
