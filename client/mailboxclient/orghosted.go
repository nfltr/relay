// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package mailboxclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// The relay's hosted signer (the relay server's /api/v1/org-hosted/<org
// id>/<op>, its spec/HostedIssuer): it holds the newest version the
// organisation's root signed (an orgid.SignedDelegation, JSON) and renews
// a listed, unrevoked member's hosted certificate under it with the same
// key. Like the mailbox it is untrusted: a peer takes a version by the
// root's signature (orgid HostedVerifier), never by where it came from.

// OrgHostedPath is the hosted signer's route for orgID and op: "delegate"
// (its key), "version" (the newest version) or "renew".
func OrgHostedPath(orgID, op string) string {
	return "/api/v1/org-hosted/" + url.PathEscape(orgID) + "/" + op
}

// MaxOrgHosted bounds a version (orgid's 100000 entries and as many CRL
// hashes, base64 in JSON) and a renewal's body.
const MaxOrgHosted = 10 << 20

// OrgHostedKey is the delegate key answer and OrgHostedCert a renewal's
// question and answer: a certificate (DER) and, in a question, the
// intermediates (DER) that chain it to the root when the hosted signer did
// not sign it (the organisation's issuer).
type (
	OrgHostedKey  struct{ Delegate []byte }
	OrgHostedCert struct {
		Cert  []byte
		Chain [][]byte `json:",omitempty"`
	}
)

// OrgHostedDelegate is the hosted signer's Ed25519 key for orgID: the key
// the root names in the versions it signs.
func (c Client) OrgHostedDelegate(ctx context.Context, orgID string) (ed25519.PublicKey, error) {
	var k OrgHostedKey
	if err := c.orgHosted(ctx, http.MethodGet, OrgHostedPath(orgID, "delegate"), nil, &k); err != nil {
		return nil, err
	}
	if len(k.Delegate) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the relay's delegate key is not Ed25519")
	}
	return k.Delegate, nil
}

// OrgHostedVersion is the newest version the relay holds for orgID (an
// orgid.SignedDelegation, JSON); nil when it holds none.
func (c Client) OrgHostedVersion(ctx context.Context, orgID string) ([]byte, error) {
	return c.orgCopy(ctx, OrgHostedPath(orgID, "version"), MaxOrgHosted)
}

// PutOrgHostedVersion gives the relay a version of orgID (an
// orgid.SignedDelegation, JSON); it keeps it when the root signed it and
// it is newer than the one held.
func (c Client) PutOrgHostedVersion(ctx context.Context, orgID string, sd []byte) error {
	return c.orgHosted(ctx, http.MethodPut, OrgHostedPath(orgID, "version"), sd, nil)
}

// OrgHostedRenew is the hosted signer's renewal of cert (DER), a member's
// certificate carrying its entry salt, signed by the hosted signer or
// chained to the root through chain: a new certificate with the same key,
// name, groups and other names.
func (c Client) OrgHostedRenew(ctx context.Context, orgID string, cert []byte, chain [][]byte) ([]byte, error) {
	body, err := json.Marshal(OrgHostedCert{Cert: cert, Chain: chain})
	if err != nil {
		return nil, err
	}
	var out OrgHostedCert
	if err := c.orgHosted(ctx, http.MethodPost, OrgHostedPath(orgID, "renew"), body, &out); err != nil {
		return nil, err
	}
	return out.Cert, nil
}

func (c Client) orgHosted(ctx context.Context, method, path string, body []byte, out any) error {
	code, data, err := c.raw(ctx, method, path, body, MaxOrgHosted)
	switch {
	case err != nil:
		return err
	case code/100 != 2:
		return decodeError(code, data)
	case out == nil:
		return nil
	}
	return json.Unmarshal(data, out)
}
