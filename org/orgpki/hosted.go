// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The hosted issuer's root side (slice 1b; the relay server's
// spec/HostedIssuer RootRevoke, RootRemove, RootDropRule): the issuer puts
// each member's entry salt in the certificates it issues once the
// organisation is hosted (SetHosted; an organisation that is not is
// unchanged), and HostedDelegation is the version of its members, revoked
// names and rules for the root to sign. A salt is the issuer's MAC of the
// name and key (no state: the same member keeps its entry across
// renewals; another key or name is another entry), so no one without the
// issuer's key can link an entry to a guessed name.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// SetHosted makes the issuer put each member's entry salt in the
// certificates it issues from now on (orgid.SaltURI).
func (i *Issuer) SetHosted(on bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.hosted = on
}

// hostedSalt is name's entry salt for key pub.
func (i *Issuer) hostedSalt(name string, pub ed25519.PublicKey) []byte {
	return mac(i.tokenKey, "nfltr-hosted-salt-v1\x00"+name+"\x00"+string(pub))[:orgid.SaltLen]
}

// saltURI is the salt URI SAN of a hosted organisation's leaf for name
// and pub; nil when it is not hosted or pub is not Ed25519.
func (i *Issuer) saltURI(name string, pub crypto.PublicKey) *url.URL {
	k, ok := pub.(ed25519.PublicKey)
	if !i.hosted || !ok {
		return nil
	}
	return &url.URL{Scheme: "nfltr", Host: orgid.Domain(i.orgID), Path: orgid.SaltURI(i.hostedSalt(name, k))}
}

// HostedDelegation is the version of the issuer's members at now for the
// root to sign (SignDelegation): an entry for every live name's newest
// key, the newest key of every revoked name in its CRL, the root's newest
// rules, delegate (the relay's key, mailboxclient OrgHostedDelegate) and
// redate (the root machine's re-date key); its number the signing time in
// milliseconds (no counter to keep: a root signs one version a
// millisecond at most), its end DelegationLife and horizon HorizonLife on.
func (i *Issuer) HostedDelegation(delegate ed25519.PublicKey, redate crypto.PublicKey, now time.Time) (orgid.Delegation, error) {
	rd, err := x509.MarshalPKIXPublicKey(redate)
	if err != nil {
		return orgid.Delegation{}, fmt.Errorf("the re-date key: %w", err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	d := orgid.Delegation{OrgID: i.orgID, Number: now.UnixMilli(), SignedAt: now, End: now.Add(orgid.DelegationLife),
		Horizon: now.Add(orgid.HorizonLife), Entries: [][]byte{}, CRL: [][]byte{}, Policy: i.policy,
		Delegate: slices.Clone(delegate), Redate: rd}
	for name, n := range i.names {
		if len(n.serials) == 0 {
			continue
		}
		c := i.certs[n.serials[len(n.serials)-1]]
		if c == nil || c.pub == "" {
			continue // an earlier issuer's leaf: no key recorded until it renews
		}
		der, err := base64.StdEncoding.DecodeString(c.pub)
		if err != nil {
			return orgid.Delegation{}, err
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		k, ok := pub.(ed25519.PublicKey)
		if err != nil || !ok {
			continue // a key the hosted signer cannot renew (not Ed25519)
		}
		e := orgid.EntryHash(i.hostedSalt(name, k), name, k, n.groups)
		if n.revoked {
			d.CRL = append(d.CRL, e)
		} else if now.Before(c.notAfter) {
			d.Entries = append(d.Entries, e)
		}
	}
	return d, d.Valid()
}
