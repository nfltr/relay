// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nfltr/relay/client/appenrol/idptest"
)

// A sign-in again on a member's device is admitted only for the account the
// member joined with (spec/orgidp/OrgIdP.tla SignerIsMember, mutant
// email-binding): an address reused at the IdP, or a second upstream
// provider linked to it, has another sub and inherits nothing.
func TestSignInAgainBindsIssuerAndSub(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	d := newDevice(t)
	if _, err := s.enrol(t, d, nil); err != nil {
		t.Fatal(err)
	}
	_, err := s.enrol(t, d, func(c map[string]any) { c["sub"] = "google|another-account" })
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "another account") {
		t.Fatalf("another account with alice's verified address on her device: %v, want refused naming the account", err)
	}
	if _, err := s.enrol(t, d, nil); err != nil {
		t.Fatalf("alice's own sign-in again after the refusal: %v", err)
	}
}

// jwksOf is the IdP's published key set.
func jwksOf(t *testing.T, idp *idptest.IdP) []byte {
	t.Helper()
	r, err := http.Get(idp.URL + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A rule's key pin (spec/orgidp README, environment: the root verifies
// against the pinned key): tokens are checked against the keys the root
// signed into the rule, never keys fetched later, so whoever serves the
// issuer's URL then (a relay in the path, a takeover) forges no sign-in.
func TestSignInRuleKeyPin(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	pin, err := KeysFromJWKS(jwksOf(t, s.idp))
	if err != nil || len(pin) != 1 {
		t.Fatalf("pin %d keys, %v", len(pin), err)
	}
	rule := SignInRule{ID: "people", Issuer: s.idp.URL, ClientIDs: []string{client}, App: "send", Groups: []string{"web"}, Keys: pin}
	if err := s.iss.AddSignInRule(rule, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.enrol(t, newDevice(t), nil); err != nil {
		t.Fatalf("a token under the pinned key: %v", err)
	}
	other := idptest.New("alice@example.com")
	defer other.Close()
	rule.Keys, err = KeysFromJWKS(jwksOf(t, other))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.iss.AddSignInRule(rule, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.enrol(t, newDevice(t), func(c map[string]any) { c["email"], c["sub"] = "bob@example.com", "sub-bob" }); !errors.Is(err, ErrRefused) {
		t.Fatalf("a token the issuer's URL signs with a key the rule does not pin: %v, want refused", err)
	}
	rule.Keys = [][]byte{[]byte("not a key")}
	if err := s.iss.AddSignInRule(rule, t0); err == nil {
		t.Fatal("a rule pinning something that is not a public key was signed")
	}
	if _, err := KeysFromJWKS([]byte(`{"keys":[]}`)); err == nil {
		t.Fatal("an empty key set gave a pin")
	}
}

// The same account at the IdP under another address signs in as no member
// either (AppEnrol.tla Reauth, mutant reauth-any-user): the certificate
// names the address it joined with; a new address joins by a new invite.
func TestSignInAgainSameAccountOtherAddress(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	d := newDevice(t)
	if _, err := s.enrol(t, d, nil); err != nil {
		t.Fatal(err)
	}
	_, err := s.enrol(t, d, func(c map[string]any) { c["email"] = "alice@elsewhere.example" })
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "another person's") {
		t.Fatalf("alice's account under another address on her device: %v, want refused", err)
	}
}
