// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The hosted issuer's delegation, the signers' side (the relay server's
// spec/HostedIssuer/HostedIssuer.tla RootRevoke, RootRemove,
// RootReplaceKey, Redate, Renew): the root signs a version
// (SignDelegation), the re-date key extends its end, content unchanged, up
// to its horizon (RedateDelegation). The hosted signer's renewal is the
// relay server's, the checks client/orghosted's (a peer's: client/orgid
// HostedVerifier).

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nfltr/relay/client/orghosted"
)

// NewEntry is a member entry for name, pub, groups and names under a fresh
// salt: the salt goes into the member's hosted certificates, the hash
// into the version.
func NewEntry(name string, pub ed25519.PublicKey, groups []string, n orghosted.Names) (salt, entry []byte, err error) {
	salt = make([]byte, orghosted.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	return salt, orghosted.EntryHash(salt, name, pub, groups, n), nil
}

// SignDelegation is the root's signature of d (its Number one more than
// the last the root signed). The caller has shown the owner what it signs.
func SignDelegation(root crypto.Signer, d orghosted.Delegation) (orghosted.SignedDelegation, error) {
	if err := d.Valid(); err != nil {
		return orghosted.SignedDelegation{}, err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return orghosted.SignedDelegation{}, err
	}
	sig, err := crypto.SignMessage(root, rand.Reader, append([]byte(orghosted.DelegationPrefix), body...), crypto.SHA256)
	if err != nil {
		return orghosted.SignedDelegation{}, fmt.Errorf("root signature: %w", err)
	}
	return orghosted.SignedDelegation{Body: body, Sig: sig}, nil
}

// RedateDelegation extends the root version sd carries to end with the
// re-date key, its content unchanged (HostedIssuer.tla Redate): end after
// the version's and by its horizon.
func RedateDelegation(redate crypto.Signer, sd orghosted.SignedDelegation, end time.Time) (orghosted.SignedDelegation, error) {
	var d orghosted.Delegation
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		return orghosted.SignedDelegation{}, fmt.Errorf("%w: %v", orghosted.ErrDelegation, err)
	}
	if !end.After(d.End) || end.After(d.Horizon) {
		return orghosted.SignedDelegation{}, fmt.Errorf("%w: a re-date ends after the version's end and by its horizon %s", orghosted.ErrDelegation, d.Horizon.UTC().Format(time.RFC3339))
	}
	sig, err := crypto.SignMessage(redate, rand.Reader, orghosted.RedateMessage(sd.Body, end), crypto.SHA256)
	if err != nil {
		return orghosted.SignedDelegation{}, fmt.Errorf("re-date signature: %w", err)
	}
	return orghosted.SignedDelegation{Body: sd.Body, Sig: sd.Sig, Redate: &orghosted.Redating{End: end, Sig: sig}}, nil
}
