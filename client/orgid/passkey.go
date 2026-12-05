// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Grant acts a passkey signs (nfltr docs/design/phone-approve.md option
// (a); spec/phoneapprove): a WebAuthn assertion (W3C WebAuthn Level 2
// section 7.2) by an approver key the root enrolled in the member log
// (orglog OpApproverKey), whose challenge is the act's own hash, so the
// credential signs grant acts and nothing else. Standard library only:
// ES256 (ECDSA P-256, SHA-256) over authenticatorData || SHA-256
// (clientDataJSON). No attestation, no ceremony state. The signature
// counter is not checked: synced passkeys report 0, and a replayed act
// changes nothing (a request is answered once, a grant revoked once, and
// the act is void after its NotAfter).
//
// A phone app's approver key (orglog Passkey.App: Android Keystore,
// StrongBox where present, user authentication per signature; a
// phone app's Approver screen) signs the same challenge itself: an
// ECDSA signature (ASN.1) over GrantActPrefix and the body with SHA-256,
// with no authenticator data or client data. Either kind answers only for
// the places of its scope, the root's delegation (spec/phoneapprove
// ScopedOnly).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nfltr/relay/client/orglog"
)

// PasskeyAssertion is a WebAuthn assertion over a grant act: Key is the
// approver key's KeyID in the member log; AuthData, ClientData and Sig are
// the authenticator's response (its authenticator data, client data JSON
// and signature).
type PasskeyAssertion struct {
	Key        string `json:"key"`
	AuthData   []byte `json:"auth_data"`
	ClientData []byte `json:"client_data"`
	Sig        []byte `json:"sig"`
}

// The authenticator data flags a grant act needs: the user present (UP)
// and verified (UV: Face ID, a PIN).
const (
	flagUP = 0x01
	flagUV = 0x04
)

// PasskeyChallenge is the WebAuthn challenge of a grant act's body: the
// SHA-256 of GrantActPrefix and it, what the page passes to
// navigator.credentials.get.
func PasskeyChallenge(body []byte) []byte {
	sum := sha256.Sum256(append([]byte(GrantActPrefix), body...))
	return sum[:]
}

// OutOfScope is the refusal of approver key k's act on the service at
// where, outside the scope the root delegated it, with the next step.
func OutOfScope(k orglog.Passkey, where, service string) error {
	return fmt.Errorf("the root delegated approver key %s for %s only, not %s/%s: on the root's machine run nfltr access approvers --enrol %s --scope %s/%s (a new key on the phone), or approve on a machine of an approver", k.Key[:12], strings.Join(k.Scope, ", "), where, service, k.Person, where, service)
}

// VerifyPasskeyAct is the approver key of st that signed sa with a
// passkey: one the log admits (enrolled, neither it nor its person
// removed), its assertion's type webauthn.get, its challenge the act's
// (PasskeyChallenge), its origin the one logged with the key and not
// cross-origin, its RP id hash the logged RP id's, UP and UV set, and its
// ES256 signature valid. The caller checks the act itself.
func VerifyPasskeyAct(st *orglog.State, sa SignedAct) (orglog.Passkey, error) {
	p := sa.Passkey
	if p == nil || len(sa.Sig) != 0 || len(sa.Cert) != 0 {
		return orglog.Passkey{}, errors.New("not a passkey's act")
	}
	k, ok := st.ApproverKeyOf(p.Key)
	if !ok {
		return orglog.Passkey{}, errors.New("the act's passkey is no approver key the member log admits")
	}
	var a GrantAct
	if err := json.Unmarshal(sa.Body, &a); err != nil {
		return orglog.Passkey{}, fmt.Errorf("the act: %w", err)
	}
	if (a.Where != "" || a.Service != "") && !k.InScope(a.Where, a.Service) { // spec/phoneapprove out-of-scope
		return orglog.Passkey{}, OutOfScope(k, a.Where, a.Service)
	}
	if k.App() {
		switch {
		case len(p.AuthData) != 0 || len(p.ClientData) != 0:
			return orglog.Passkey{}, errors.New("a phone app's key signs the act's challenge, with no WebAuthn assertion")
		case !ecdsa.VerifyASN1(k.Pub, PasskeyChallenge(sa.Body), p.Sig):
			return orglog.Passkey{}, errors.New("the phone app key's signature does not verify")
		}
		return k, nil
	}
	var cd struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	if err := json.Unmarshal(p.ClientData, &cd); err != nil {
		return orglog.Passkey{}, fmt.Errorf("the passkey's client data: %w", err)
	}
	rp := sha256.Sum256([]byte(k.RPID))
	switch {
	case cd.Type != "webauthn.get":
		return orglog.Passkey{}, fmt.Errorf("the passkey's client data is of type %q, not webauthn.get", cd.Type)
	case cd.Challenge != base64.RawURLEncoding.EncodeToString(PasskeyChallenge(sa.Body)):
		return orglog.Passkey{}, errors.New("the passkey signed another challenge than this act's")
	case cd.Origin != k.Origin || cd.CrossOrigin || cd.TopOrigin != "":
		return orglog.Passkey{}, fmt.Errorf("the passkey signed on %q, not on its origin %s", cd.Origin, k.Origin)
	case len(p.AuthData) < 37 || !bytes.Equal(p.AuthData[:32], rp[:]):
		return orglog.Passkey{}, fmt.Errorf("the passkey's authenticator data is not for RP id %s", k.RPID)
	case p.AuthData[32]&flagUP == 0 || p.AuthData[32]&flagUV == 0:
		return orglog.Passkey{}, errors.New("the passkey's user was not present and verified")
	}
	cdh := sha256.Sum256(p.ClientData)
	sum := sha256.Sum256(append(bytes.Clone(p.AuthData), cdh[:]...))
	if !ecdsa.VerifyASN1(k.Pub, sum[:], p.Sig) {
		return orglog.Passkey{}, errors.New("the passkey's signature does not verify")
	}
	return k, nil
}
