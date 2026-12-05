// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package mailboxclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/nfltr/relay/client/orghosted"
)

// The relay's hosted signer (client/orghosted Path; the relay server's
// spec/HostedIssuer): it holds the newest version the organisation's root
// signed (an orghosted.SignedDelegation, JSON) and renews a listed,
// unrevoked member's hosted certificate under it with the same key. Like
// the mailbox it is untrusted: a peer takes a version by the root's
// signature (orghosted.Verifier), never by where it came from.

// OrgHostedDelegate is the hosted signer's Ed25519 key for orgID: the key
// the root names in the versions it signs.
func (c Client) OrgHostedDelegate(ctx context.Context, orgID string) (ed25519.PublicKey, error) {
	var k orghosted.Key
	if err := c.orgHosted(ctx, http.MethodGet, orghosted.Path(orgID, "delegate"), nil, &k); err != nil {
		return nil, err
	}
	if len(k.Delegate) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the relay's delegate key is not Ed25519")
	}
	return k.Delegate, nil
}

// OrgHostedVersion is the newest version the relay holds for orgID (an
// orghosted.SignedDelegation, JSON); nil when it holds none.
func (c Client) OrgHostedVersion(ctx context.Context, orgID string) ([]byte, error) {
	return c.orgCopy(ctx, orghosted.Path(orgID, "version"), orghosted.MaxBody)
}

// PutOrgHostedVersion gives the relay a version of orgID (an
// orghosted.SignedDelegation, JSON); it keeps it when the root signed it and
// it is newer than the one held.
func (c Client) PutOrgHostedVersion(ctx context.Context, orgID string, sd []byte) error {
	return c.orgHosted(ctx, http.MethodPut, orghosted.Path(orgID, "version"), sd, nil)
}

// OrgHostedRenew is the hosted signer's renewal of cert (DER), a member's
// certificate carrying its entry salt: a new certificate with the same
// key, name, groups and names, when its entry is listed and not revoked.
func (c Client) OrgHostedRenew(ctx context.Context, orgID string, cert []byte) ([]byte, error) {
	body, err := json.Marshal(orghosted.Cert{Cert: cert})
	if err != nil {
		return nil, err
	}
	var out orghosted.Cert
	if err := c.orgHosted(ctx, http.MethodPost, orghosted.Path(orgID, "renew"), body, &out); err != nil {
		return nil, err
	}
	return out.Cert, nil
}

// OrgHostedStamp is the hosted signer's newest stamp over the
// organisation's issuer CRL, with that CRL and its issuer (an
// orghosted.StampAnswer, JSON); nil when it holds none. The hosted signer
// stamps again when the one it holds is orghosted.StampEvery old.
func (c Client) OrgHostedStamp(ctx context.Context, orgID string) ([]byte, error) {
	return c.orgCopy(ctx, orghosted.Path(orgID, "stamp"), orghosted.MaxBody)
}

// OrgHostedAskStamp asks the hosted signer for a stamp over the issuer CRL
// numbered n or newer (a removal's: people remove succeeds only with one).
// It is refused while the relay's copy of the CRL is older.
func (c Client) OrgHostedAskStamp(ctx context.Context, orgID string, n int64) (orghosted.StampAnswer, error) {
	body, err := json.Marshal(orghosted.StampAsk{Number: n})
	if err != nil {
		return orghosted.StampAnswer{}, err
	}
	var out orghosted.StampAnswer
	err = c.orgHosted(ctx, http.MethodPost, orghosted.Path(orgID, "stamp"), body, &out)
	return out, err
}

// SuspendOrgHosted asks the hosted signer to renew orgID's member name no
// more (the certificate it holds ends within a day) until a version the
// root signs later resumes it (orghosted.Delegation Resume). Suspending a
// suspended member again changes nothing.
func (c Client) SuspendOrgHosted(ctx context.Context, orgID, name string) error {
	body, err := json.Marshal(orghosted.Suspend{Name: name})
	if err != nil {
		return err
	}
	return c.orgHosted(ctx, http.MethodPost, orghosted.Path(orgID, "suspend"), body, nil)
}

func (c Client) orgHosted(ctx context.Context, method, path string, body []byte, out any) error {
	code, data, err := c.raw(ctx, method, path, body, orghosted.MaxBody)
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
