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
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/nfltr/relay/client/orghosted"
	"github.com/nfltr/relay/client/orgid"
)

// SetHosted makes the issuer put each member's entry salt in the
// certificates it issues from now on (orghosted.SaltURI).
func (i *Issuer) SetHosted(on bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.hosted = on
}

// hostedSalt is name's entry salt for key pub.
func (i *Issuer) hostedSalt(name string, pub ed25519.PublicKey) []byte {
	return mac(i.tokenKey, "nfltr-hosted-salt-v1\x00"+name+"\x00"+string(pub))[:orghosted.SaltLen]
}

// saltURI is the salt URI SAN of a hosted organisation's leaf for name
// and pub; nil when it is not hosted or pub is not Ed25519.
func (i *Issuer) saltURI(name string, pub crypto.PublicKey) *url.URL {
	k, ok := pub.(ed25519.PublicKey)
	if !i.hosted || !ok {
		return nil
	}
	return &url.URL{Scheme: "nfltr", Host: orgid.Domain(i.orgID), Path: orghosted.SaltURI(i.hostedSalt(name, k))}
}

// HostedDelegation is the version of the issuer's members at now for the
// root to sign (SignDelegation): an entry for every live name's newest
// key, the newest key of every revoked name in its CRL, the root's newest
// rules, delegate (the relay's key, mailboxclient OrgHostedDelegate) and
// redate (the root machine's re-date key); its number the given one (more
// than the last version the root signed), its end DelegationLife and
// horizon HorizonLife on.
func (i *Issuer) HostedDelegation(number int64, delegate ed25519.PublicKey, redate crypto.PublicKey, now time.Time) (orghosted.Delegation, error) {
	rd, err := x509.MarshalPKIXPublicKey(redate)
	if err != nil {
		return orghosted.Delegation{}, fmt.Errorf("the re-date key: %w", err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	var pol json.RawMessage
	if i.policy != nil {
		if pol, err = json.Marshal(i.policy); err != nil {
			return orghosted.Delegation{}, err
		}
	}
	d := orghosted.Delegation{OrgID: i.orgID, Number: number, SignedAt: now, End: now.Add(orghosted.DelegationLife),
		Horizon: now.Add(orghosted.HorizonLife), Entries: [][]byte{}, CRL: [][]byte{}, Policy: pol,
		Delegate: slices.Clone(delegate), Redate: rd}
	for name, n := range i.names {
		e, c, err := i.hostedEntry(name, n)
		if err != nil {
			return orghosted.Delegation{}, err
		}
		if e == nil {
			continue
		}
		if n.revoked {
			d.CRL = append(d.CRL, e)
		} else if now.Before(c.notAfter) {
			d.Entries = append(d.Entries, e)
		}
	}
	return d, d.Valid()
}

// HostedEntry is the entry (orghosted.EntryHash) of the member name's
// newest key, for a version's Resume; an error when name has none the
// hosted signer renews (no such member, revoked, not Ed25519).
func (i *Issuer) HostedEntry(name string) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	n, ok := i.names[name]
	if !ok || n.revoked {
		return nil, fmt.Errorf("%q is not a member of this organisation", name)
	}
	e, _, err := i.hostedEntry(name, n)
	if err == nil && e == nil {
		err = fmt.Errorf("%q has no key the relay's hosted signer renews", name)
	}
	return e, err
}

// hostedEntry is name's entry and newest certificate, nil when the hosted
// signer cannot renew it (no key recorded, not Ed25519). Callers hold mu.
func (i *Issuer) hostedEntry(name string, n *nameRec) ([]byte, *certRec, error) {
	if len(n.serials) == 0 {
		return nil, nil, nil
	}
	c := i.certs[n.serials[len(n.serials)-1]]
	if c == nil || c.pub == "" {
		return nil, nil, nil // an earlier issuer's leaf: no key recorded until it renews
	}
	der, err := base64.StdEncoding.DecodeString(c.pub)
	if err != nil {
		return nil, nil, err
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	k, ok := pub.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, nil, nil // a key the hosted signer cannot renew (not Ed25519)
	}
	return orghosted.EntryHash(i.hostedSalt(name, k), name, k, n.groups, orghosted.Names{Machine: n.machineID, Person: n.dev.Person, App: n.dev.App}), c, nil
}
