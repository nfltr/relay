// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The vendor's end of a cross-organisation grant (crossgrant.go is the
// serving machine's): this machine, of the vendor's organisation, holds a
// grant the customer's issuer signed for its key. A session to the
// customer's machine checks that machine under the customer's root (its
// verifier, which the caller made from the relay's copy of the customer's
// root, pinned by the customer's organisation id, and its CRL, never its
// member log: org/orgenrol TrustOrg, Foreign), and presents its own chain, the grant and the
// customer's issuer: the four certificates CheckCrossGrant reads.

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// Foreign makes v the verifier of another organisation, as a vendor's
// machine holds its customer's: a server is that organisation's machine
// when its certificate chains through an unrevoked issuer to the root the
// organisation id names, bears the name dialled and is on no fresh CRL.
// The member log is not asked: it lists every machine and person of the
// customer, and the relay gives it to no other account. What
// the log adds inside an organisation, a stolen issuer key's unlogged
// certificate refused, the vendor does not have of its customer.
func (v *Verifier) Foreign() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.foreign = true
}

type crossOrg struct {
	ver    *Verifier
	issuer *x509.Certificate
	grants []*x509.Certificate
}

// revoked reports whether grant c is on the CRL of co's issuer that co's
// verifier holds (the customer's revoke of a grant puts its serial
// there until the grant's end: org/orgpki grantSerials).
func (co crossOrg) revoked(c *x509.Certificate) bool {
	if co.ver == nil || co.issuer == nil {
		return false
	}
	co.ver.mu.Lock()
	defer co.ver.mu.Unlock()
	crl := co.ver.crls[KeyFingerprint(co.issuer.PublicKey)]
	return crl != nil && crl.revoked[c.SerialNumber.String()]
}

// TakeCrossOrg holds org, a customer's organisation: ver its verifier
// (org/orgenrol TrustOrg, under the root org's id names), issuer its
// issuer's certificate and grants the grants that issuer signed for this
// machine's key, as its answers to this machine's organisation carry them
// (org/orgenrol CrossGrants): a session to org's machines presents them.
// An issuer ver's root did not certify is refused, a grant that issuer
// did not sign is dropped.
func (m *Identity) TakeCrossOrg(org string, ver *Verifier, issuer *x509.Certificate, grants []*x509.Certificate) error {
	if org == m.orgID || ver == nil || ver.orgID != org {
		return fmt.Errorf("org: the verifier is not organisation %s's, another than this machine's", org)
	}
	if issuer == nil {
		return fmt.Errorf("org: no issuer of organisation %s", org)
	}
	ver.mu.Lock()
	_, err := ver.verify(issuer, nil, "", time.Now())
	ver.mu.Unlock()
	if err != nil {
		return fmt.Errorf("org: organisation %s's issuer: %w", org, err)
	}
	grants = slices.DeleteFunc(slices.Clone(grants), func(g *x509.Certificate) bool { return g.CheckSignatureFrom(issuer) != nil })
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cross == nil {
		m.cross = map[string]crossOrg{}
	}
	m.cross[org] = crossOrg{ver: ver, issuer: issuer, grants: grants}
	return nil
}

// CrossFor is the customer's organisation whose grant for this machine's
// key, to service at machine where, is unexpired at now: its issuer's or
// a direct one its approver signed (TakeDirectGrant); "" for none (a
// member's session).
func (m *Identity) CrossFor(where, service string, now time.Time) string {
	cert, err := m.Certificate()
	if err != nil || cert == nil || cert.Leaf == nil {
		return ""
	}
	m.mu.Lock()
	orgs := slices.Sorted(maps.Keys(m.cross))
	m.mu.Unlock()
	for _, org := range orgs {
		m.mu.Lock()
		g := crossGrantFor(m.cross[org], cert.Leaf, where, service, now)
		m.mu.Unlock()
		if g != nil || m.directGrantFor(cert, org, service, KindMachine+":"+where, now) != nil {
			return org
		}
	}
	return ""
}

// CrossHeld is one service of another organisation's machine this
// machine holds a grant for.
type CrossHeld struct {
	Org, Where, Service string
	Until               time.Time // the newest such grant's end
}

// CrossHeld are the services of customers' machines this machine's key
// holds a grant for (TakeCrossOrg) that is unexpired at now, ordered by
// organisation, machine and service: what a listing of this machine's
// dial names adds to its own account's (the relay lists nothing across
// accounts). A grant is held until its end or until the customer's CRL
// this machine holds lists it; a revoke newer than that CRL shows only as
// the customer's machine's refusal.
func (m *Identity) CrossHeld(now time.Time) []CrossHeld {
	cert, err := m.Certificate()
	if err != nil || cert == nil || cert.Leaf == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []CrossHeld
	for _, org := range slices.Sorted(maps.Keys(m.cross)) {
		for _, c := range m.cross[org].grants {
			g, ok := GrantOf(c)
			where, machine := strings.CutPrefix(g.Where, KindMachine+":")
			if !ok || !machine || !now.Before(c.NotAfter) || !bytes.Equal(c.RawSubjectPublicKeyInfo, cert.Leaf.RawSubjectPublicKeyInfo) || m.cross[org].revoked(c) {
				continue
			}
			if i := slices.IndexFunc(out, func(h CrossHeld) bool { return h.Org == org && h.Where == where && h.Service == g.Service }); i >= 0 {
				if c.NotAfter.After(out[i].Until) {
					out[i].Until = c.NotAfter
				}
				continue
			}
			out = append(out, CrossHeld{Org: org, Where: where, Service: g.Service, Until: c.NotAfter})
		}
	}
	for _, a := range m.crossDirect(cert, now) { // the customer's approvers' direct grants (directGrantFor)
		where, _ := strings.CutPrefix(a.Where, KindMachine+":")
		if i := slices.IndexFunc(out, func(h CrossHeld) bool { return h.Org == a.OrgID && h.Where == where && h.Service == a.Service }); i >= 0 {
			if a.Until.After(out[i].Until) {
				out[i].Until = a.Until
			}
			continue
		}
		out = append(out, CrossHeld{Org: a.OrgID, Where: where, Service: a.Service, Until: a.Until})
	}
	slices.SortFunc(out, func(a, b CrossHeld) int {
		return cmp.Or(strings.Compare(a.Org, b.Org), strings.Compare(a.Where, b.Where), strings.Compare(a.Service, b.Service))
	})
	return out
}

// crossDirect are the direct grants in GrantsFile for cert's key of an
// organisation this machine took (TakeCrossOrg) to a machine's service,
// in force at now: what directGrantFor presents to it. Callers hold mu.
func (m *Identity) crossDirect(cert *tls.Certificate, now time.Time) []GrantAct {
	b, err := os.ReadFile(filepath.Join(m.dir, GrantsFile)) // #nosec G304 -- a file of the machine's own directory
	if err != nil {
		return nil
	}
	own, _ := orglog.KeyID(cert.Leaf.PublicKey)
	var out []GrantAct
	for _, l := range strings.Split(string(b), "\n") {
		var s SignedAct
		var a GrantAct
		if json.Unmarshal([]byte(l), &s) != nil || json.Unmarshal(s.Body, &a) != nil {
			continue
		}
		if _, held := m.cross[a.OrgID]; held && a.Key == own && strings.HasPrefix(a.Where, KindMachine+":") && !now.Before(a.NB) && now.Before(a.Until) {
			out = append(out, a)
		}
	}
	return out
}

// crossGrantFor is co's latest-ending grant for leaf's key to service at
// where, unexpired at now and not on the customer's CRL held.
func crossGrantFor(co crossOrg, leaf *x509.Certificate, where, service string, now time.Time) *x509.Certificate {
	var best *x509.Certificate
	for _, c := range co.grants {
		g, ok := GrantOf(c)
		if !ok || g.Service != service || g.Where != KindMachine+":"+where || !now.Before(c.NotAfter) ||
			!bytes.Equal(c.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) || co.revoked(c) {
			continue
		}
		if best == nil || c.NotAfter.After(best.NotAfter) {
			best = c
		}
	}
	return best
}

// CrossClientTLS is the TLS client of a session to service at machine
// where of the customer's organisation org (CrossFor): the server checked
// as that machine under the customer's verifier, this machine's chain,
// the grant and the customer's issuer presented; admitted as ClientTLS's.
func (m *Identity) CrossClientTLS(org, where, service string, admitted func(certs []*x509.Certificate, until time.Time)) *tls.Config {
	m.mu.Lock()
	co := m.cross[org]
	m.mu.Unlock()
	check := func(certs []*x509.Certificate, now time.Time) (time.Time, error) {
		until, err := m.CrossCheckServer(org, where, certs, now)
		if err != nil {
			return until, fmt.Errorf("the server is not machine %s of organisation %s: %w", where, org, err)
		}
		return until, nil
	}
	cfg := m.clientTLS(MachineDNS(where, org), check, admitted)
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert, err := m.Certificate()
		if err != nil || cert == nil || cert.Leaf == nil {
			return cert, err
		}
		g := crossGrantFor(co, cert.Leaf, where, service, time.Now())
		if g == nil {
			g = m.directGrantFor(cert, org, service, KindMachine+":"+where, time.Now())
		}
		if g == nil || co.issuer == nil {
			return nil, fmt.Errorf("org: this machine holds no grant of organisation %s for %s/%s", org, where, service)
		}
		out := *cert
		out.Certificate = append(slices.Clip(cert.Certificate), g.Raw, co.issuer.Raw)
		return &out, nil
	}
	return cfg
}

// CrossCheckServer is CrossClientTLS's check of the server, for a held
// session's re-check (Hold).
func (m *Identity) CrossCheckServer(org, where string, certs []*x509.Certificate, now time.Time) (time.Time, error) {
	m.mu.Lock()
	co := m.cross[org]
	m.mu.Unlock()
	if co.ver == nil || len(certs) != 2 {
		return time.Time{}, errNoChain
	}
	id, err := co.ver.Check(certs[0], certs[1], Peer{Name: where}, now)
	return id.Until, err
}
