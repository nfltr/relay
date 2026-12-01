// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The vendor's end of a cross-organisation grant (crossgrant.go is the
// serving machine's): this machine, of the vendor's organisation, holds a
// grant the customer's issuer signed for its key. A session to the
// customer's machine checks that machine under the customer's root (its
// verifier, which the caller made from the relay's copy of the customer's
// root, pinned by the customer's organisation id, and its CRL and member
// log: org/orgenrol Trust), and presents its own chain, the grant and the
// customer's issuer: the four certificates CheckCrossGrant reads.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"
)

type crossOrg struct {
	ver    *Verifier
	issuer *x509.Certificate
	grants []*x509.Certificate
}

// TakeCrossOrg holds org, a customer's organisation: ver its verifier
// (org/orgenrol Trust under the root org's id pins) and status its
// issuer's signed status, which the caller checked under ver's root
// (relay org orgpki), whose grants for this machine's key its sessions to
// org's machines present.
func (m *Identity) TakeCrossOrg(org string, ver *Verifier, status []byte) error {
	var sm struct {
		Body []byte `json:"body"`
	}
	var st struct {
		OrgID  string `json:"org_id"`
		Issuer []byte `json:"issuer"`
	}
	if err := json.Unmarshal(status, &sm); err != nil {
		return err
	}
	if err := json.Unmarshal(sm.Body, &st); err != nil {
		return err
	}
	if st.OrgID != org || org == m.orgID {
		return fmt.Errorf("org: the status is organisation %q's, not %s's", st.OrgID, org)
	}
	iss, err := x509.ParseCertificate(st.Issuer)
	if err != nil {
		return fmt.Errorf("org: the status's issuer: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cross == nil {
		m.cross = map[string]crossOrg{}
	}
	m.cross[org] = crossOrg{ver: ver, issuer: iss, grants: grantsIn(status)}
	return nil
}

// CrossFor is the customer's organisation whose grant for this machine's
// key, to service at machine where, is unexpired at now: "" for none (a
// member's session).
func (m *Identity) CrossFor(where, service string, now time.Time) string {
	cert, err := m.Certificate()
	if err != nil || cert == nil || cert.Leaf == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, org := range slices.Sorted(maps.Keys(m.cross)) {
		if crossGrantFor(m.cross[org], cert.Leaf, where, service, now) != nil {
			return org
		}
	}
	return ""
}

// crossGrantFor is co's newest grant for leaf's key to service at where,
// unexpired at now.
func crossGrantFor(co crossOrg, leaf *x509.Certificate, where, service string, now time.Time) *x509.Certificate {
	var best *x509.Certificate
	for _, c := range co.grants {
		g, ok := GrantOf(c)
		if !ok || g.Service != service || g.Where != KindMachine+":"+where || !now.Before(c.NotAfter) ||
			!bytes.Equal(c.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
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
