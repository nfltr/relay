// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The hosted issuer's delegation, the signers' side (the relay server's
// spec/HostedIssuer/HostedIssuer.tla RootRevoke, RootRemove,
// RootReplaceKey, Redate, Renew): the root signs a version
// (SignDelegation), the re-date key extends its end, content unchanged, up
// to its horizon (RedateDelegation), and the hosted signer renews a
// listed, unrevoked member's certificate with the same key and groups,
// ending by the version's end (HostedRenew). The peer's checks are
// client/orgid HostedVerifier.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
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

// HostedRenew is the hosted signer's renewal of cur, a member's hosted
// certificate, under the version h it holds (HostedIssuer.tla Renew,
// HostedOnlyExtends): pub must be cur's key (no rekey: Fable #9), its
// entry listed and not revoked, and the new certificate ends
// HostedCertLife on, by h's end. delegate is h's delegate key.
func HostedRenew(delegate ed25519.PrivateKey, h orgid.HeldDelegation, cur *x509.Certificate, pub ed25519.PublicKey, now time.Time) ([]byte, error) {
	old, ok := cur.PublicKey.(ed25519.PublicKey)
	if !ok || !old.Equal(pub) {
		return nil, fmt.Errorf("%w: a hosted renewal keeps the key; a new key waits for the root's machine", ErrRefused)
	}
	if !bytes.Equal(delegate.Public().(ed25519.PublicKey), h.Delegate) {
		return nil, fmt.Errorf("%w: this delegate key is not version %d's", ErrRefused, h.Number)
	}
	salt, err := saltOf(cur)
	if err != nil {
		return nil, err
	}
	e := orgid.EntryHash(salt, cur.Subject.CommonName, old, cur.Subject.OrganizationalUnit) // cur's entry: listed, unrevoked
	has := func(l [][]byte) bool { return slices.ContainsFunc(l, func(x []byte) bool { return bytes.Equal(x, e) }) }
	if !has(h.Entries) || has(h.CRL) {
		return nil, fmt.Errorf("%w: %q is not a listed, unrevoked member of version %d", ErrRefused, cur.Subject.CommonName, h.Number)
	}
	if !now.Before(h.Until) {
		return nil, fmt.Errorf("%w: the delegation ended", ErrRefused)
	}
	return IssueHosted(delegate, h.OrgID, cur.Subject.CommonName, cur.Subject.OrganizationalUnit, pub, salt, cur.URIs, now, h.Until)
}

// IssueHosted is a hosted certificate of organisation orgID for name,
// groups and pub carrying salt (and uris, the member's other URI SANs),
// signed by delegate, from now for HostedCertLife, ending by until.
func IssueHosted(delegate ed25519.PrivateKey, orgID, name string, groups []string, pub ed25519.PublicKey, salt []byte, uris []*url.URL, now, until time.Time) ([]byte, error) {
	end := now.Add(orgid.HostedCertLife)
	if until.Before(end) {
		end = until
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	us := slices.DeleteFunc(slices.Clone(uris), func(u *url.URL) bool { return strings.HasPrefix(u.Path, "/salt/") })
	us = append(us, &url.URL{Scheme: "nfltr", Host: orgid.Domain(orgID), Path: orgid.SaltURI(salt)})
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: name, OrganizationalUnit: slices.Clone(groups)},
		NotBefore: now.Add(-time.Minute), NotAfter: end, URIs: us, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "nfltr hosted signer"}}
	return x509.CreateCertificate(rand.Reader, tmpl, parent, pub, delegate)
}

// saltOf is a hosted certificate's entry salt.
func saltOf(c *x509.Certificate) ([]byte, error) {
	for _, u := range c.URIs {
		if v, ok := strings.CutPrefix(u.Path, "/salt/"); ok && u.Scheme == "nfltr" {
			if s, err := base64.RawURLEncoding.DecodeString(v); err == nil && len(s) == orgid.SaltLen {
				return s, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: %q carries no entry salt", ErrRefused, c.Subject.CommonName)
}
