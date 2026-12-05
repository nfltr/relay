// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Direct grants: an approver-signed grant that needs no issuer
// (spec/proverif/approvedirect.pv, and the TLA+ model of the same design
// kept with the closed relay server: Open, DirectRevoke, Deliver). The approval (GrantAct, Act approve)
// names the requester's key (Key, an orglog.KeyID) and its window [NB,
// Until); the requester's own key signs the certificate that carries it
// (DirectCarrier), and the serving machine checks root -> approvers rule
// -> approver key -> grant -> requester (checkApproval), the rule's cap,
// then the revocations: a revoke of the request signed by the root or by
// the grant's own approver, taken directly (TakeGrantRevoke) or listed on
// the issuer's CRL (the list the hosted signer re-dates, DirectSerial),
// which must be fresh. An approval without Key is carried by the issuer's
// certificate as before (checkCarrier).

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// GrantRevokeAct is a revoke of request ID (relay org orgpki GrantRevoke).
const GrantRevokeAct = "revoke"

// rootRevoker marks a root-signed revoke in Verifier.grantRevs.
const rootRevoker = "root"

// DirectSerial is the serial of every direct grant of request id of
// organisation orgID: what the issuer's CRL lists when that request is
// revoked (the hosted list, the fallback of TakeGrantRevoke).
func DirectSerial(orgID, id string) *big.Int {
	sum := sha256.Sum256([]byte("nfltr-direct-grant-v1\x00" + orgID + "\x00" + id))
	return new(big.Int).SetBytes(sum[:16])
}

// DirectCarrier is the certificate the requester's key (leaf's, key)
// signs to carry direct grant sa (SignedAct JSON) in its sessions, after
// its own certificate and its issuer's (Identity.ClientCertificate).
func DirectCarrier(sa []byte, leaf *x509.Certificate, key crypto.Signer) (*x509.Certificate, error) {
	var s SignedAct
	var a GrantAct
	if json.Unmarshal(sa, &s) != nil || json.Unmarshal(s.Body, &a) != nil || a.Key == "" {
		return nil, errors.New("not a direct grant")
	}
	tmpl := &x509.Certificate{SerialNumber: DirectSerial(a.OrgID, a.ID), NotBefore: a.NB, NotAfter: a.Until,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{GrantURI(a.OrgID, Grant{Request: a.ID, Who: a.Who, Where: a.Where, Service: a.Service, Approval: string(sa)})}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, leaf.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// TakeGrantRevoke takes a revoke of a grant's request (SignedAct JSON):
// signed by the root (no Cert), or by a machine key (Cert), which revokes
// only the grants that key signed (an approver's own revoke reaching the
// serving machine directly).
func (v *Verifier) TakeGrantRevoke(raw []byte) error {
	_, err := v.takeGrantRevoke(raw)
	return err
}

// takeGrantRevoke is TakeGrantRevoke; added: the revoke was not held.
func (v *Verifier) takeGrantRevoke(raw []byte) (added bool, err error) {
	var sa SignedAct
	var a GrantAct
	if json.Unmarshal(raw, &sa) != nil || json.Unmarshal(sa.Body, &a) != nil || a.Act != GrantRevokeAct || a.ID == "" {
		return false, errors.New("org: not a grant revoke")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if a.OrgID != v.orgID {
		return false, errors.New("org: a revoke of another organisation")
	}
	msg := append([]byte(GrantActPrefix), sa.Body...)
	by := rootRevoker
	if sa.Cert == nil {
		if !RootSigned(v.root, msg, sa.Sig) {
			return false, errors.New("org: a revoke not signed by the root")
		}
	} else {
		c, err := x509.ParseCertificate(sa.Cert)
		if err != nil || !RootSigned(c, msg, sa.Sig) {
			return false, errors.New("org: a revoke not signed by its certificate's key")
		}
		if by, err = orglog.KeyID(c.PublicKey); err != nil {
			return false, err
		}
	}
	if v.grantRevs[a.ID][by] {
		return false, nil
	}
	if v.grantRevs == nil {
		v.grantRevs = map[string]map[string]bool{}
	}
	if v.grantRevs[a.ID] == nil {
		v.grantRevs[a.ID] = map[string]bool{}
	}
	v.grantRevs[a.ID][by] = true
	if v.revLines == nil {
		v.revLines = map[string][]byte{}
	}
	v.revLines[a.ID+" "+by] = bytes.Clone(raw)
	return true, nil
}

// TakeRevokes takes revokes of direct grants (orggossip.RevokeTaker: a
// peer's, or this machine's own approver's, RevokeDirect) and keeps the
// new ones in RevokesFile; a held session is checked again.
func (m *Identity) TakeRevokes(revokes [][]byte) (changed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var add []byte
	for _, r := range revokes {
		var line bytes.Buffer
		if json.Compact(&line, r) != nil {
			continue
		}
		if ok, _ := m.ver.takeGrantRevoke(line.Bytes()); ok {
			add = append(append(add, line.Bytes()...), '\n')
		}
	}
	if add == nil {
		return false
	}
	if f, err := os.OpenFile(filepath.Join(m.dir, RevokesFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil { // #nosec G304 -- a file of the machine's own directory
		_, _ = f.Write(add)
		_ = f.Close()
	}
	m.signal()
	return true
}

// checkDirect is checkApproval's tail for a direct grant a, signed by
// approver key key, presented by leaf (issued by issuer): the key, the
// window, the rule's cap and the revocations; next bounds the session
// (the list's NextUpdate). Callers hold mu.
func (v *Verifier) checkDirect(g *x509.Certificate, gr Grant, a GrantAct, key string, issuer, leaf *x509.Certificate, now time.Time) (next time.Time, why string, err error) {
	lk, _ := orglog.KeyID(leaf.PublicKey)
	capOf := v.log.State().ApproverCaps[orglog.Place{Service: a.Service, Place: a.Where}]
	crl := v.crls[KeyFingerprint(issuer.PublicKey)]
	switch {
	case a.Key != lk: // NoWiden: another requester
		return time.Time{}, "who", errors.New("the grant is another key's")
	case g.URIs[0].Host != Domain(v.orgID) || gr.Who != a.Who || gr.Where != a.Where || gr.Service != a.Service:
		return time.Time{}, "service", errors.New("the carrier does not restate its grant")
	case a.NB.IsZero() || now.Before(a.NB):
		return time.Time{}, "early", fmt.Errorf("the grant starts at %s", a.NB.UTC().Format(time.RFC3339))
	case capOf > 0 && a.Until.Sub(a.NB) > capOf: // the root's cap for the service
		return time.Time{}, "cap", fmt.Errorf("the grant runs %s, past the root's cap of %s for %s/%s", a.Until.Sub(a.NB), capOf, a.Where, a.Service)
	case v.grantRevs[a.ID][rootRevoker] || v.grantRevs[a.ID][key]: // RevokeBound: the root's or its approver's revoke, sent directly
		return time.Time{}, "revoked", fmt.Errorf("grant %s was revoked", a.ID)
	case crl == nil:
		return time.Time{}, "nocrl", errors.New("no revocation list of the session's issuer: fail closed")
	case !now.Before(crl.next):
		return time.Time{}, "lapsed", errors.New("the revocation list lapsed: fail closed for grants")
	case crl.revoked[DirectSerial(v.orgID, a.ID).String()]: // the hosted list
		return time.Time{}, "revoked", fmt.Errorf("grant %s was revoked", a.ID)
	}
	return crl.next, "", nil
}

// TakeDirectGrant keeps direct grant sa (SignedAct JSON, as its approver
// signed it) in GrantsFile when it names this machine's key: its sessions
// to the grant's service present it (ClientCertificate). The serving
// machine checks everything else.
func (m *Identity) TakeDirectGrant(sa []byte) error {
	var s SignedAct
	var a GrantAct
	if json.Unmarshal(sa, &s) != nil || json.Unmarshal(s.Body, &a) != nil || a.Act != GrantApproveAct || a.Key == "" {
		return errors.New("org: not a direct grant")
	}
	cert, err := m.Certificate()
	if err != nil || cert == nil || cert.Leaf == nil {
		return errors.New("org: this machine holds no certificate")
	}
	if k, _ := orglog.KeyID(cert.Leaf.PublicKey); k != a.Key {
		return errors.New("org: the grant is another key's")
	}
	var line bytes.Buffer
	if err := json.Compact(&line, sa); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(m.dir, GrantsFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- a file of the machine's own directory
	if err != nil {
		return err
	}
	_, err = f.WriteString(line.String() + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// directGrantFor is the carrier of the direct grant of organisation org
// in GrantsFile for this machine's key (cert) and service, in force at
// now, the latest ending: for the place where when there is one, else for
// any place.
func (m *Identity) directGrantFor(cert *tls.Certificate, org, service, where string, now time.Time) *x509.Certificate {
	b, err := os.ReadFile(filepath.Join(m.dir, GrantsFile)) // #nosec G304 -- a file of the machine's own directory
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if err != nil || !ok {
		return nil
	}
	own, _ := orglog.KeyID(cert.Leaf.PublicKey)
	var best []byte
	var bestA GrantAct
	for _, l := range strings.Split(string(b), "\n") {
		var s SignedAct
		var a GrantAct
		if json.Unmarshal([]byte(l), &s) != nil || json.Unmarshal(s.Body, &a) != nil {
			continue
		}
		if a.Key != own || a.OrgID != org || a.Service != service || now.Before(a.NB) || !now.Before(a.Until) {
			continue
		}
		exact, bestExact := a.Where == where, best != nil && bestA.Where == where
		if best == nil || exact && !bestExact || exact == bestExact && a.Until.After(bestA.Until) {
			best, bestA = []byte(l), a
		}
	}
	if best == nil {
		return nil
	}
	c, err := DirectCarrier(best, cert.Leaf, signer)
	if err != nil {
		return nil
	}
	return c
}

// CheckApprover is what a serving machine holding v's log would say of
// an approval by the machine of cert of who's request for where/service:
// nil when the log binds cert's key to a person the root's approvers rule
// names for it (or an admin key), not who itself (an approver's machine
// checks before it signs a direct grant).
func (v *Verifier) CheckApprover(cert *x509.Certificate, where, service, who string) error {
	return v.checkApprover(cert, where, service, who, true)
}

// CheckCrossApprover is CheckApprover for another organisation's
// request: a serving machine admits a cross-organisation approval only
// by a person the root's approvers rule names for where/service
// (CheckCrossGrant), never by an admin key alone.
func (v *Verifier) CheckCrossApprover(cert *x509.Certificate, where, service, who string) error {
	return v.checkApprover(cert, where, service, who, false)
}

// NotApproverError is CheckApprover's and CheckCrossApprover's refusal
// of a person the root's approvers rule does not name for where/service.
type NotApproverError struct{ Person, Where, Service string }

func (e *NotApproverError) Error() string {
	return fmt.Sprintf("%s is not an approver the root named for %s/%s", e.Person, e.Where, e.Service)
}

func (v *Verifier) checkApprover(cert *x509.Certificate, where, service, who string, admin bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return ErrNoMemberLog
	}
	key, err := orglog.KeyID(cert.PublicKey)
	if err != nil {
		return err
	}
	st := v.log.State()
	m, ok := st.Admits(key)
	switch {
	case !ok || m.Person == "":
		return errors.New("this machine's key is not one the member log binds to a person")
	case !slices.Contains(st.ApproversOf(service, where), m.Person) && !(admin && ApprovesAny(st, key)):
		return &NotApproverError{Person: m.Person, Where: where, Service: service}
	case who == KindPerson+":"+m.Person:
		return errors.New("an approver never approves their own request")
	}
	return nil
}
