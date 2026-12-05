// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The hosted issuer's delegation, the signers' side (the relay server's
// spec/HostedIssuer/HostedIssuer.tla RootRevoke, RootRemove,
// RootReplaceKey, Redate, Renew): the root signs a version
// (SignDelegation), the re-date key extends its end, content unchanged, up
// to its horizon (RedateDelegation). The hosted signer's renewal is
// client/orgid HostedRenew (the relay server calls it), the peer's checks
// client/orgid HostedVerifier.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// NewEntry is a member entry for name, pub and groups under a fresh salt:
// the salt goes into the member's hosted certificates, the hash into the
// version.
func NewEntry(name string, pub ed25519.PublicKey, groups []string) (salt, entry []byte, err error) {
	salt = make([]byte, orgid.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	return salt, orgid.EntryHash(salt, name, pub, groups), nil
}

// SignDelegation is the root's signature of d (its Number one more than
// the last the root signed). The caller has shown the owner what it signs.
func SignDelegation(root crypto.Signer, d orgid.Delegation) (orgid.SignedDelegation, error) {
	if err := d.Valid(); err != nil {
		return orgid.SignedDelegation{}, err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return orgid.SignedDelegation{}, err
	}
	sig, err := crypto.SignMessage(root, rand.Reader, append([]byte(orgid.DelegationPrefix), body...), crypto.SHA256)
	if err != nil {
		return orgid.SignedDelegation{}, fmt.Errorf("root signature: %w", err)
	}
	return orgid.SignedDelegation{Body: body, Sig: sig}, nil
}

// RedateDelegation extends the root version sd carries to end with the
// re-date key, its content unchanged (HostedIssuer.tla Redate): end after
// the version's and by its horizon.
func RedateDelegation(redate crypto.Signer, sd orgid.SignedDelegation, end time.Time) (orgid.SignedDelegation, error) {
	var d orgid.Delegation
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		return orgid.SignedDelegation{}, fmt.Errorf("%w: %v", orgid.ErrDelegation, err)
	}
	if !end.After(d.End) || end.After(d.Horizon) {
		return orgid.SignedDelegation{}, fmt.Errorf("%w: a re-date ends after the version's end and by its horizon %s", orgid.ErrDelegation, d.Horizon.UTC().Format(time.RFC3339))
	}
	sig, err := crypto.SignMessage(redate, rand.Reader, orgid.RedateMessage(sd.Body, end), crypto.SHA256)
	if err != nil {
		return orgid.SignedDelegation{}, fmt.Errorf("re-date signature: %w", err)
	}
	return orgid.SignedDelegation{Body: sd.Body, Sig: sd.Sig, Redate: &orgid.Redating{End: end, Sig: sig}}, nil
}
