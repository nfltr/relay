// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// A test organisation in nfltr's certificate profile: a root (an ECDSA
// key), its recovery, an issuer whose policy is groups and whose names are
// the organisation's domain, machine certificates and CRLs. The issuer itself is nfltr's; this is a stand-in
// with throwaway keys that makes what it makes.

var t0 = time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)

const (
	machineLife = 24 * time.Hour
	crlLife     = time.Hour
)

type testOrg struct {
	orgID   string
	rootKey *ecdsa.PrivateKey
	root    *x509.Certificate
	recKey  ed25519.PrivateKey
	rec     *x509.Certificate
	issKey  ed25519.PrivateKey
	iss     *x509.Certificate
	groups  []string
	preLog  bool // its issuer certificates name no member log: an organisation from before the log (lane LOGMIGRATE)
	crlNum  int64
	revoked []*big.Int
	ver     *Verifier
	dirs    []string   // machine directories, for CRL updates
	ml      *memberLog // the member log enrol and enrolDir add their leaves to (lane RH3: no log, no admission)
	// alice: the approver of machine:web/svc grantFor's grants carry
	alice    *x509.Certificate
	aliceKey ed25519.PrivateKey
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	return k
}

func serialNumber(t testing.TB) *big.Int {
	t.Helper()
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	check(t, err)
	return sn
}

func mint(t testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	check(t, err)
	c, err := x509.ParseCertificate(der)
	check(t, err)
	return c
}

func caTemplate(t testing.TB, cn string, at time.Time, life time.Duration) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: serialNumber(t), Subject: pkix.Name{CommonName: cn},
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(life),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
	}
}

// rootCert is a root of orgID under key at (signed by signer, or self).
func rootCert(t testing.TB, orgID string, pub crypto.PublicKey, parent *x509.Certificate, signer crypto.Signer, at time.Time) *x509.Certificate {
	tmpl := caTemplate(t, rootCNPrefix+orgID, at, 10*365*24*time.Hour)
	if parent == nil {
		parent = tmpl
	}
	return mint(t, tmpl, parent, pub, signer)
}

func newTestOrg(t testing.TB, at time.Time) *testOrg {
	t.Helper()
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	spki, err := x509.MarshalPKIXPublicKey(rk.Public())
	check(t, err)
	sum := sha256.Sum256(spki)
	o := &testOrg{orgID: fmt.Sprintf("o-%x", sum[:13]), rootKey: rk, recKey: newKey(t), groups: []string{"web", "db", "ci"}}
	testOrgs.Store(o.orgID, o)
	o.root = rootCert(t, o.orgID, rk.Public(), nil, rk, at)
	rt := caTemplate(t, rootCNPrefix+o.orgID+recoverySuffix, at, 10*365*24*time.Hour)
	rt.KeyUsage = x509.KeyUsageCertSign
	o.rec = mint(t, rt, rt, o.recKey.Public(), o.recKey)
	o.certifyIssuer(t, at)
	o.ver, err = NewVerifier(o.root, o.rec, Fingerprint(o.root), Fingerprint(o.rec))
	check(t, err)
	return o
}

// certifyIssuer makes a new issuer under the current root.
func (o *testOrg) certifyIssuer(t testing.TB, at time.Time) {
	t.Helper()
	o.issKey = newKey(t)
	tmpl := caTemplate(t, rootCNPrefix+o.orgID+" issuer", at, 30*24*time.Hour)
	tmpl.Subject.OrganizationalUnit = slices.Clone(o.groups)
	tmpl.MaxPathLen, tmpl.MaxPathLenZero = 0, true
	tmpl.PermittedDNSDomainsCritical, tmpl.PermittedDNSDomains = true, []string{Domain(o.orgID)}
	if !o.preLog {
		tmpl.URIs = []*url.URL{MemberLogURI(o.orgID)}
	}
	o.iss = mint(t, tmpl, o.root, o.issKey.Public(), o.rootKey)
	o.crlNum, o.revoked = 0, nil
}

// leafTemplate is a machine's leaf in the profile (domain orgID).
func leafTemplate(t testing.TB, orgID, name string, groups []string, at time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: serialNumber(t),
		Subject:      pkix.Name{CommonName: name, OrganizationalUnit: slices.Clone(groups)},
		DNSNames:     []string{MachineDNS(name, orgID)},
		URIs:         []*url.URL{{Scheme: "nfltr", Host: Domain(orgID), Path: machineURIPath + "m-" + name}},
		NotBefore:    at.Add(-time.Minute), NotAfter: at.Add(machineLife),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
}

// enrol is name's certificate in groups from the issuer, and its key.
func (o *testOrg) enrol(t testing.TB, name string, groups ...string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	k := newKey(t)
	c := mint(t, leafTemplate(t, o.orgID, name, groups, t0), o.iss, k.Public(), o.issKey)
	o.logged(t, c)
	return c, k
}

// logged is c added to the organisation's member log, which the verifier
// takes (a rogue organisation's verifier refuses it: not its root).
func (o *testOrg) logged(t testing.TB, c *x509.Certificate) *x509.Certificate {
	t.Helper()
	o.memberLog(t).add(c)
	_, _ = o.ver.TakeLog(o.ml.lines())
	_, _ = o.ver.TakeCheckpoint(o.ml.checkpoint(), t0)
	return c
}

// crl is the issuer's next CRL at at, revoking every serial revoked so far.
func (o *testOrg) crl(t testing.TB, at time.Time) []byte {
	t.Helper()
	o.crlNum++
	var entries []x509.RevocationListEntry
	for _, sn := range o.revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: sn, RevocationTime: at})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(o.crlNum), ThisUpdate: at, NextUpdate: at.Add(crlLife), RevokedCertificateEntries: entries}, o.iss, o.issKey)
	check(t, err)
	return der
}

func (o *testOrg) takeCRL(t testing.TB, at time.Time) {
	t.Helper()
	check(t, o.ver.TakeCRL(o.crl(t, at), o.iss, at))
}

// rotate is the owner's rotation at at: the recovery key certifies a new
// root, which certifies a new issuer.
func (o *testOrg) rotate(t testing.TB, at time.Time) *x509.Certificate {
	t.Helper()
	nk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	o.root, o.rootKey = rootCert(t, o.orgID, nk.Public(), o.rec, o.recKey, at), nk
	o.certifyIssuer(t, at)
	if o.ml != nil { // the log follows: a recovery key's rotate entry
		o.ml.rotated()
		for _, d := range o.dirs {
			o.ml.write(d)
		}
	}
	return o.root
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// enrolDir enrols name in groups at t0 into the directory dir (the layout
// nfltr org join writes, an SSH host certificate block included) and
// publishes the issuer's CRL at now into every directory.
func (o *testOrg) enrolDir(t testing.TB, dir, name string, now time.Time, groups ...string) *x509.Certificate {
	t.Helper()
	k := newKey(t)
	c := mint(t, leafTemplate(t, o.orgID, name, groups, now), o.iss, k.Public(), o.issKey)
	check(t, os.MkdirAll(dir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
	pk, err := x509.MarshalPKCS8PrivateKey(k)
	check(t, err)
	write := func(file string, data []byte) { check(t, os.WriteFile(filepath.Join(dir, file), data, 0o600)) }
	write(RootFile, certPEM(o.root.Raw))
	write(RecoveryFile, certPEM(o.rec.Raw))
	write(CertFile, slices.Concat(certPEM(c.Raw), certPEM(o.iss.Raw), pem.EncodeToMemory(&pem.Block{Type: "NFLTR SSH HOST CERTIFICATE", Bytes: []byte("host")})))
	write(KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	o.dirs = append(o.dirs, dir)
	o.memberLog(t).add(c)
	for _, d := range o.dirs {
		o.ml.write(d)
	}
	o.publishCRL(t, now)
	return c
}

// publishCRL writes the issuer's next CRL at now into every directory.
func (o *testOrg) publishCRL(t testing.TB, now time.Time) []byte {
	t.Helper()
	der := o.crl(t, now)
	for _, d := range o.dirs {
		check(t, os.WriteFile(filepath.Join(d, CRLFile), der, 0o600))
	}
	return der
}

// revoke revokes c (its serial in every later CRL).
func (o *testOrg) revoke(c *x509.Certificate) { o.revoked = append(o.revoked, c.SerialNumber) }

func load(t testing.TB, dir string) *Identity {
	t.Helper()
	m, err := Load(dir)
	check(t, err)
	return m
}

func refused(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted, want refused", what)
	}
}

// issuersCRL is the root's CRL of issuers number num at at, listing the
// issuer certificates revoked; signer is the root's key unless given.
func (o *testOrg) issuersCRL(t testing.TB, num int64, at time.Time, signer crypto.Signer, revoked ...*x509.Certificate) []byte {
	t.Helper()
	if signer == nil {
		signer = o.rootKey
	}
	var entries []x509.RevocationListEntry
	for _, c := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: at})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(num), ThisUpdate: at, NextUpdate: at.Add(30 * 24 * time.Hour), RevokedCertificateEntries: entries}, o.root, signer)
	check(t, err)
	return der
}

// policy signs p (OrgID and Number filled in when unset) with the root key.
func (o *testOrg) policy(t testing.TB, p Policy) SignedPolicy {
	t.Helper()
	if p.OrgID == "" {
		p.OrgID = o.orgID
	}
	if p.Number == 0 {
		p.Number = 1
	}
	body, err := json.Marshal(p)
	check(t, err)
	sum := sha256.Sum256(append([]byte(PolicyPrefix), body...))
	sig, err := ecdsa.SignASN1(rand.Reader, o.rootKey, sum[:])
	check(t, err)
	return SignedPolicy{Body: body, Sig: sig}
}

// status is the issuer's signed status at at, its CRL lasting until next,
// carrying sp (nil: no policy), as relay org orgpki.SignedStatus (JSON).
func (o *testOrg) status(t testing.TB, at, next time.Time, sp *SignedPolicy) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"org_id": o.orgID, "at": at.UTC(), "issuer": o.iss.Raw,
		"crl": map[string]any{"number": o.crlNum, "next_update": next.UTC()}, "members": []any{}, "policy": sp})
	check(t, err)
	msg, err := json.Marshal(map[string][]byte{"body": body, "sig": ed25519.Sign(o.issKey, append([]byte(statusPrefix), body...))})
	check(t, err)
	return msg
}

// allow has m take a fresh status whose rules let groups use every
// service of every machine of the organisation's groups and of m.
func (o *testOrg) allow(t testing.TB, m *Identity, groups ...string) {
	t.Helper()
	var rules []Rule
	for _, g := range groups {
		rules = append(rules, Rule{Who: "group:" + g, Where: "machine:" + m.cert.Leaf.Subject.CommonName, Service: AnyService})
	}
	sp := o.policy(t, Policy{Rules: rules})
	allowAt = allowAt.Add(time.Second)
	_, err := m.TakeStatus(o.status(t, allowAt, time.Now().Add(crlLife), &sp), time.Now())
	check(t, err)
}

// allowAt makes each allow's status newer than the last.
var allowAt = time.Now()

// testOrgs is every test organisation by id (srvOrg).
var testOrgs sync.Map

// srvOrg is the test organisation m is a machine of.
func srvOrg(t testing.TB, m *Identity) *testOrg {
	t.Helper()
	o, ok := testOrgs.Load(m.OrgID())
	if !ok {
		t.Fatalf("no test organisation %s", m.OrgID())
	}
	return o.(*testOrg)
}
