// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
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
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// testOrg is a throwaway organisation in nfltr's certificate profile (as
// orgid's own tests make one): a root, its recovery, an issuer for the
// groups web, db and ci, machine directories as nfltr org join writes them
// and the issuer's CRLs. Machines are *orgid.Identity loaded from them.
type testOrg struct {
	t       *testing.T
	orgID   string
	rootKey *ecdsa.PrivateKey
	root    *x509.Certificate
	rec     *x509.Certificate
	issKey  ed25519.PrivateKey
	iss     *x509.Certificate
	crlNum  int64
	revoked []*big.Int
	dirs    []string
	ids     []*orgid.Identity
	certs   map[string]*x509.Certificate
	log     *orglog.Log // the member log the root signs every machine into (lane RH3: no log, no admission)
}

// must is v, or a panic (a broken fixture) for err.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newTestOrg(t *testing.T) *testOrg {
	rk := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	sum := sha256.Sum256(must(x509.MarshalPKIXPublicKey(rk.Public())))
	o := &testOrg{t: t, orgID: fmt.Sprintf("o-%x", sum[:13]), rootKey: rk, certs: map[string]*x509.Certificate{}}
	now := time.Now()
	o.root = o.mint(o.ca("nfltr org "+o.orgID, now), nil, rk.Public(), rk)
	_, recKey, _ := ed25519.GenerateKey(rand.Reader)
	rt := o.ca("nfltr org "+o.orgID+" recovery", now)
	rt.KeyUsage = x509.KeyUsageCertSign
	o.rec = o.mint(rt, nil, recKey.Public(), recKey)
	_, o.issKey, _ = ed25519.GenerateKey(rand.Reader)
	it := o.ca("nfltr org "+o.orgID+" issuer", now)
	it.Subject.OrganizationalUnit = []string{"web", "db", "ci"}
	it.MaxPathLen, it.MaxPathLenZero = 0, true
	it.PermittedDNSDomainsCritical, it.PermittedDNSDomains = true, []string{orgid.Domain(o.orgID)}
	it.URIs = []*url.URL{orgid.MemberLogURI(o.orgID)} // an organisation with a member log (lane LOGMIGRATE)
	o.iss = o.mint(it, o.root, o.issKey.Public(), o.rootKey)
	_, r1, _ := ed25519.GenerateKey(rand.Reader)
	_, r2, _ := ed25519.GenerateKey(rand.Reader)
	g := must(orglog.Sign(rk, orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: now.UTC().Format(time.RFC3339),
		Body: must(orglog.Body(orglog.Genesis{Name: "test", Root: must(orglog.EncodeKey(rk.Public())), Recovery: []string{must(orglog.EncodeKey(r1.Public())), must(orglog.EncodeKey(r2.Public()))}, Domains: []string{orgid.Domain(o.orgID)}}))}))
	o.log = orglog.New(must(orglog.Parse(g)).ID())
	ok(o.log.Merge(g))
	o.logged(orglog.OpPersonAdd, orglog.PersonAdd{Email: "owner@example.com"})
	return o
}

// logged is the root's op appended to the member log.
func (o *testOrg) logged(op string, body any) {
	h, n := o.log.Head()
	line := must(orglog.Sign(o.rootKey, orglog.Entry{V: 1, Org: must(orglog.Parse(o.log.Chain()[0])).ID(), N: n + 1, Prev: h, Op: op, At: time.Now().UTC().Format(time.RFC3339), Body: must(orglog.Body(body))}))
	ok(o.log.Append(line, time.Now()))
}

func (o *testOrg) ca(cn string, at time.Time) *x509.Certificate {
	return &x509.Certificate{SerialNumber: o.serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1}
}

func (o *testOrg) serial() *big.Int {
	return must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)))
}

// mint is tmpl signed by signer as parent (nil: self-signed).
func (o *testOrg) mint(tmpl, parent *x509.Certificate, pub any, signer any) *x509.Certificate {
	if parent == nil {
		parent = tmpl
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer))
	return must(x509.ParseCertificate(der))
}

// machine enrols name in groups into a directory of its own and loads it.
func (o *testOrg) machine(t *testing.T, name string, groups ...string) *orgid.Identity {
	now := time.Now()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	c := o.mint(&x509.Certificate{
		SerialNumber: o.serial(), Subject: pkix.Name{CommonName: name, OrganizationalUnit: slices.Clone(groups)},
		DNSNames:  []string{orgid.MachineDNS(name, o.orgID)},
		URIs:      []*url.URL{{Scheme: "nfltr", Host: orgid.Domain(o.orgID), Path: "/machine/m-" + name}},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, o.iss, k.Public(), o.issKey)
	o.certs[name] = c
	o.logged(orglog.OpMachineAdd, orglog.MachineAdd{Key: must(orglog.EncodeKey(k.Public())), Machine: name, Person: "owner@example.com", Groups: append([]string{}, groups...)})
	dir := filepath.Join(t.TempDir(), name)
	ok(os.MkdirAll(dir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
	pem1 := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	write := func(file string, data []byte) { ok(os.WriteFile(filepath.Join(dir, file), data, 0o600)) }
	write(orgid.RootFile, pem1(o.root.Raw))
	write(orgid.RecoveryFile, pem1(o.rec.Raw))
	write(orgid.CertFile, slices.Concat(pem1(c.Raw), pem1(o.iss.Raw)))
	write(orgid.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(k))}))
	o.dirs = append(o.dirs, dir)
	lines := o.log.Lines()
	for _, d := range o.dirs {
		write := append(slices.Concat(lines...)[:0:0], []byte{}...)
		for _, l := range lines {
			write = append(append(write, l...), '\n')
		}
		ok(os.WriteFile(filepath.Join(d, orgid.LogFile), write, 0o600))
	}
	// the root's checkpoint of the log (lane CHECKPOINT: a machine with none admits no one)
	cp := must(orglog.SignCheckpoint(o.rootKey, orglog.NewCheckpoint(o.log, nil, now.Add(-time.Hour).Truncate(time.Second))))
	for _, d := range o.dirs {
		ok(os.WriteFile(filepath.Join(d, orgid.CheckpointFile), cp, 0o600))
	}
	for _, id := range o.ids { // the machines loaded before take the new entry
		must(id.TakeGossip(lines, nil, cp))
	}
	o.publishCRL()
	id := must(orgid.Load(dir))
	o.ids = append(o.ids, id)
	o.allowDB(id, name)
	return id
}

// allowDB has id take a status whose access rules let group db use every
// service of machine name (the root's policy, the issuer's status).
func (o *testOrg) allowDB(id *orgid.Identity, name string) {
	body := must(json.Marshal(orgid.Policy{OrgID: o.orgID, Number: 1, Rules: []orgid.Rule{{Who: "group:db", Where: "machine:" + name, Service: orgid.AnyService}}}))
	sum := sha256.Sum256(append([]byte(orgid.PolicyPrefix), body...))
	sp := orgid.SignedPolicy{Body: body, Sig: must(ecdsa.SignASN1(rand.Reader, o.rootKey, sum[:]))}
	now := time.Now()
	st := must(json.Marshal(map[string]any{"org_id": o.orgID, "at": now.UTC(), "issuer": o.iss.Raw,
		"crl": map[string]any{"next_update": now.Add(time.Hour).UTC()}, "policy": sp}))
	msg := must(json.Marshal(map[string][]byte{"body": st, "sig": ed25519.Sign(o.issKey, append([]byte("nfltr-org-status-v1\x00"), st...))}))
	must(id.TakeStatus(msg, now))
}

// publishCRL writes the issuer's next CRL into every machine directory.
func (o *testOrg) publishCRL() {
	now := time.Now()
	o.crlNum++
	var entries []x509.RevocationListEntry
	for _, sn := range o.revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: sn, RevocationTime: now})
	}
	der := must(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(o.crlNum),
		ThisUpdate: now.Add(-time.Second), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries}, o.iss, o.issKey))
	for _, d := range o.dirs {
		ok(os.WriteFile(filepath.Join(d, orgid.CRLFile), der, 0o600))
	}
}

// revoke revokes name and has every machine read the new CRL (Changed
// fires on each).
func (o *testOrg) revoke(name string) {
	o.revoked = append(o.revoked, o.certs[name].SerialNumber)
	o.publishCRL()
	for _, id := range o.ids {
		must(id.Reload(time.Now()))
	}
}

// ok panics (a broken fixture) on err.
func ok(err error) { must(0, err) }
