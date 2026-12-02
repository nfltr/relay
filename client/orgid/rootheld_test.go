// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The serving machine's check once it holds the organisation's member log
// (lane RH2, nfltr docs/decisions/root-held-membership-2026-11-28.md
// section 2): the log admits the key (step 1), a rule or an approval the
// log binds (step 3), the issuer's CRL held and fresh, and its leaf naming
// what the log names (step 4). The issuer's key alone admits no member
// and grants nothing (make smoke-test-moat rows 13 and 14). Logs are built
// with client/orglog directly: the issuer writes none before lane RH3.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// memberLog is a test organisation's member log, signed by its root.
type memberLog struct {
	t   testing.TB
	o   *testOrg
	log *orglog.Log
	rec ed25519.PrivateKey // a recovery key of the genesis: rotates to the org's new root (testOrg.rotate)
}

func (o *testOrg) memberLog(t testing.TB) *memberLog {
	t.Helper()
	if o.ml != nil {
		return o.ml
	}
	enc := func(pub crypto.PublicKey) string {
		s, err := orglog.EncodeKey(pub)
		check(t, err)
		return s
	}
	rec := newKey(t)
	body, err := orglog.Body(orglog.Genesis{Name: "acme", Root: enc(o.rootKey.Public()), Recovery: []string{enc(rec.Public()), enc(newKey(t).Public())}, Domains: []string{Domain(o.orgID)}})
	check(t, err)
	line, err := orglog.Sign(o.rootKey, orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: t0.Format(time.RFC3339), Body: body})
	check(t, err)
	e, err := orglog.Parse(line)
	check(t, err)
	l := &memberLog{t: t, o: o, log: orglog.New(e.ID()), rec: rec}
	check(t, l.log.Merge(line))
	o.ml = l
	return l
}

// sign appends op by s on the head and returns its line (the entry must be
// valid: tests of refusals sign theirs with on).
func (l *memberLog) sign(s crypto.Signer, op string, body any) []byte {
	l.t.Helper()
	line := l.on(s, op, body)
	if err := l.log.Append(line, t0); err != nil {
		l.t.Fatalf("the test log refused its own %s: %v", op, err)
	}
	return line
}

// on is op by s on the head, not merged.
func (l *memberLog) on(s crypto.Signer, op string, body any) []byte {
	l.t.Helper()
	b, err := orglog.Body(body)
	check(l.t, err)
	h, n := l.log.Head()
	ge, err := orglog.Parse(l.log.Chain()[0])
	check(l.t, err)
	line, err := orglog.Sign(s, orglog.Entry{V: 1, Org: ge.ID(), N: n + 1, Prev: h, Op: op, At: t0.Format(time.RFC3339), Body: b})
	check(l.t, err)
	return line
}

// add is the root's machine add of leaf's key with leaf's name, person and
// groups (its person added first when new).
func (l *memberLog) add(leaf *x509.Certificate) {
	l.t.Helper()
	k, err := orglog.KeyID(leaf.PublicKey)
	check(l.t, err)
	st := l.log.State()
	if _, held := st.Machines[k]; held { // enrol and enrolDir added it
		return
	}
	for old, m := range st.Machines { // a name enrolled again under a new key: the old key leaves first
		if m.Machine == leaf.Subject.CommonName {
			l.sign(l.o.rootKey, orglog.OpMachineRemove, orglog.MachineRemove{Key: old})
		}
	}
	p := PersonOf(leaf)
	if p == "" {
		p = "owner@acme.com" // a token-enrolled machine: the log names a person for every machine
	}
	l.addAs(leaf, leaf.Subject.CommonName, p, leaf.Subject.OrganizationalUnit)
}

func (l *memberLog) addAs(leaf *x509.Certificate, name, person string, groups []string) {
	l.t.Helper()
	if _, ok := l.log.State().Persons[person]; person != "" && !ok {
		l.sign(l.o.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: person})
	}
	k, err := orglog.EncodeKey(leaf.PublicKey)
	check(l.t, err)
	if groups == nil {
		groups = []string{}
	}
	l.sign(l.o.rootKey, orglog.OpMachineAdd, orglog.MachineAdd{Key: k, Machine: name, Person: person, Groups: groups})
}

func (l *memberLog) remove(leaf *x509.Certificate) {
	l.t.Helper()
	k, err := orglog.KeyID(leaf.PublicKey)
	check(l.t, err)
	l.sign(l.o.rootKey, orglog.OpMachineRemove, orglog.MachineRemove{Key: k})
}

func (l *memberLog) approvers(service, place string, persons ...string) {
	l.t.Helper()
	l.sign(l.o.rootKey, orglog.OpApprovers, orglog.Approvers{Service: service, Place: place, Persons: persons})
}

func (l *memberLog) lines() [][]byte { return l.log.Lines() }

// rotated is the recovery key's rotate entry to the organisation's
// current root (testOrg.rotate).
func (l *memberLog) rotated() {
	l.t.Helper()
	r, err := orglog.EncodeKey(l.o.rootKey.Public())
	check(l.t, err)
	l.sign(l.rec, orglog.OpRotate, orglog.Rotate{Root: r})
}

// write puts the log in dir's LogFile, as a member keeps it.
func (l *memberLog) write(dir string) {
	l.t.Helper()
	check(l.t, os.WriteFile(filepath.Join(dir, LogFile), append(bytes.Join(l.lines(), []byte("\n")), '\n'), 0o600))
	check(l.t, os.WriteFile(filepath.Join(dir, CheckpointFile), l.checkpoint(), 0o600))
}

// checkpoint is the root's checkpoint of the head, signed an hour before
// the test runs (lane CHECKPOINT: a machine with none admits no one): it
// holds for the tests at t0 and at the wall clock.
func (l *memberLog) checkpoint() []byte {
	l.t.Helper()
	return l.checkpointAt(time.Now().Add(-time.Hour))
}

// checkpointAt is the root's checkpoint of the head signed at at.
func (l *memberLog) checkpointAt(at time.Time) []byte {
	l.t.Helper()
	line, err := orglog.SignCheckpoint(l.o.rootKey, orglog.NewCheckpoint(l.log, nil, at.Truncate(time.Second)))
	check(l.t, err)
	return line
}

// take is v's TakeLog of the log and its TakeCheckpoint of checkpoint().
func (l *memberLog) take(v *Verifier) (bool, error) {
	l.t.Helper()
	changed, err := v.TakeLog(l.lines())
	if err == nil {
		_, err = v.TakeCheckpoint(l.checkpoint(), time.Now())
	}
	return changed, err
}

// person is name's certificate for person in groups from the issuer.
func (o *testOrg) person(t testing.TB, name, person string, groups ...string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	k := newKey(t)
	tmpl := leafTemplate(t, o.orgID, name, groups, t0)
	if person != "" {
		tmpl.EmailAddresses = []string{person}
	}
	c := mint(t, tmpl, o.iss, k.Public(), o.issKey)
	leafKeys.Store(string(c.Raw), k)
	return c, k
}

// approval is an approver's act on request id for who at where/service
// until until, signed by its machine (cert, key).
func approval(t testing.TB, orgID, id, who, where, service string, until time.Time, cert *x509.Certificate, key ed25519.PrivateKey) []byte {
	t.Helper()
	body, err := json.Marshal(GrantAct{OrgID: orgID, Act: GrantApproveAct, ID: id, Who: who, Where: where, Service: service, Until: until, NotAfter: until,
		Digest: digestOf(testRequest(orgID, "", ""))})
	check(t, err)
	sa, err := json.Marshal(SignedAct{Body: body, Sig: ed25519.Sign(key, append([]byte(GrantActPrefix), body...)), Cert: cert.Raw})
	check(t, err)
	return sa
}

// grantCert is the issuer's grant certificate for client's key carrying
// approval (nil: none, as an issuer alone signs it).
func (o *testOrg) grantCert(t testing.TB, client *x509.Certificate, who, where, service string, until time.Time, approval []byte) *x509.Certificate {
	t.Helper()
	return mint(t, &x509.Certificate{SerialNumber: serialNumber(t), NotBefore: t0.Add(-time.Minute), NotAfter: until,
		BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{GrantURI(o.orgID, Grant{Request: "r-12345678", Who: who, Where: where, Service: service, By: "ana@acme.com", Approval: string(carried(t, o.orgID, approval, client))})},
	}, o.iss, client.PublicKey, o.issKey)
}

// grantOrg: the issuer's CRL held, a log naming bob (a person's machine)
// and ana (the approver of machine:db-1/pg, her machine ana-1), and the
// check of bob's session at db-1.
type grantOrg struct {
	o          *testOrg
	l          *memberLog
	bob, ana   *x509.Certificate
	anaKey     ed25519.PrivateKey
	self       Checked
	at, until  time.Time
	bobChecked Checked
}

func newGrantOrg(t testing.TB) *grantOrg {
	o := newTestOrg(t, t0)
	o.takeCRL(t, t0)
	g := &grantOrg{o: o, l: o.memberLog(t), at: t0.Add(time.Minute), until: t0.Add(30 * time.Minute)}
	g.bob, _ = o.person(t, "bob-1", "bob@acme.com", "ci")
	var k ed25519.PrivateKey
	g.ana, k = o.person(t, "ana-1", "ana@acme.com", "ci")
	g.anaKey = k
	g.l.add(g.bob)
	g.l.add(g.ana)
	g.l.approvers("pg", "machine:db-1", "ana@acme.com")
	_, err := g.l.take(o.ver)
	check(t, err)
	g.self = Checked{Name: "db-1", Groups: []string{"db"}}
	g.bobChecked, err = o.ver.Check(g.bob, o.iss, Peer{}, g.at)
	check(t, err)
	return g
}

// honest is ana's approval of bob's request for db-1/pg.
func (g *grantOrg) honest(t testing.TB) []byte {
	return approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, g.ana, g.anaKey)
}

// admit is db-1's check of bob's session for pg by the grant carrying a.
func (g *grantOrg) admit(t testing.TB, a []byte) error {
	gc := g.o.grantCert(t, g.bob, "person:bob@acme.com", "machine:db-1", "pg", g.until, a)
	_, _, err := g.o.ver.CheckGrant(gc, g.o.iss, g.bob, g.bobChecked, g.self, []string{"pg"}, g.at)
	return err
}

// Step 1, and row 13's shape: a leaf the issuer's key (or a copy of it)
// signs for a key the log does not hold is refused, however well it
// chains; the same machine's logged key is admitted; a removal ends it.
func TestOrgLogAdmitsOnlyLoggedKeys(t *testing.T) {
	o := newTestOrg(t, t0)
	o.takeCRL(t, t0)
	at := t0.Add(time.Minute)
	ana, _ := o.person(t, "ana-1", "ana@acme.com", "ci")
	rogue, _ := o.person(t, "rogue-1", "", "ci")
	if _, err := o.ver.Check(rogue, o.iss, Peer{}, at); err == nil { // lane RH3: no log held, no one admitted
		t.Fatal("a machine holding no member log admitted a leaf")
	}
	l := o.memberLog(t)
	l.add(ana)
	changed, err := l.take(o.ver)
	if err != nil || !changed {
		t.Fatalf("TakeLog: %v %v", changed, err)
	}
	if _, err := o.ver.Check(rogue, o.iss, Peer{}, at); err == nil || !strings.Contains(err.Error(), "member log does not admit") {
		t.Fatalf("a leaf for a key the log does not hold: %v", err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err != nil {
		t.Fatalf("a logged key: %v", err)
	}
	l.remove(ana)
	if changed, err := l.take(o.ver); err != nil || !changed {
		t.Fatalf("TakeLog of the removal: %v %v", changed, err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err == nil {
		t.Fatal("a removed key admitted (its leaf is on no CRL)")
	}
}

// Step 4: the leaf must name the log's machine, person and groups: a wider
// group, another person or name refuses, with the log's line.
func TestOrgLeafDisagreesWithTheLog(t *testing.T) {
	o := newTestOrg(t, t0)
	o.takeCRL(t, t0)
	at := t0.Add(time.Minute)
	ana, k := o.person(t, "ana-1", "ana@acme.com", "ci")
	l := o.memberLog(t)
	l.addAs(ana, "ana-1", "ana@acme.com", []string{"web"})
	_, err := l.take(o.ver)
	check(t, err)
	_, err = o.ver.Check(ana, o.iss, Peer{}, at)
	if !errors.Is(err, ErrLogDisagrees) || !strings.Contains(err.Error(), "org: issuer certificate disagrees with the log") {
		t.Fatalf("a leaf in groups the log does not name: %v", err)
	}
	// The same key re-certified as another machine or person.
	for _, tmpl := range []func(*x509.Certificate){
		func(c *x509.Certificate) {
			c.Subject.CommonName, c.DNSNames = "db-1", []string{MachineDNS("db-1", o.orgID)}
		},
		func(c *x509.Certificate) { c.EmailAddresses = []string{"eve@acme.com"} },
	} {
		c := leafTemplate(t, o.orgID, "ana-1", []string{"web"}, t0)
		c.EmailAddresses = []string{"ana@acme.com"}
		tmpl(c)
		leaf := mint(t, c, o.iss, k.Public(), o.issKey)
		if _, err := o.ver.Check(leaf, o.iss, Peer{}, at); !errors.Is(err, ErrLogDisagrees) {
			t.Errorf("%s/%v: %v", leaf.Subject.CommonName, leaf.EmailAddresses, err)
		}
	}
	right := leafTemplate(t, o.orgID, "ana-1", []string{"web"}, t0)
	right.EmailAddresses = []string{"ana@acme.com"}
	if _, err := o.ver.Check(mint(t, right, o.iss, k.Public(), o.issKey), o.iss, Peer{}, at); err != nil {
		t.Fatalf("the leaf naming the log's entry: %v", err)
	}
}

// Step 4's freshness, deny only: a logged key is refused while no CRL of
// its issuer is held, and once the held one lapsed.
func TestOrgLogNeedsAFreshCRL(t *testing.T) {
	o := newTestOrg(t, t0)
	at := t0.Add(time.Minute)
	ana, _ := o.person(t, "ana-1", "ana@acme.com", "ci")
	l := o.memberLog(t)
	l.add(ana)
	_, err := l.take(o.ver)
	check(t, err)
	if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err == nil {
		t.Fatal("admitted with no CRL of the issuer held")
	}
	o.takeCRL(t, t0)
	if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err != nil {
		t.Fatal(err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, t0.Add(crlLife)); err == nil {
		t.Fatal("admitted on a lapsed CRL")
	}
}

// A log of another root is never pinned: the machine then admits no one
// (fail closed), never the leaf's word.
func TestOrgLogOfAnotherRootAdmitsNoOne(t *testing.T) {
	o := newTestOrg(t, t0)
	o.takeCRL(t, t0)
	ana, _ := o.person(t, "ana-1", "ana@acme.com", "ci")
	other := newTestOrg(t, t0)
	l := other.memberLog(t)
	l.add(ana)
	if _, err := o.ver.TakeLog(l.lines()); err == nil {
		t.Fatal("another root's log taken")
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, t0.Add(time.Minute)); err == nil {
		t.Fatal("a machine whose log was refused admits by the leaf")
	}
}

// Step 3, and row 14's shape: a grant the issuer alone signed admits
// nothing; ana's approval does, and only as the log and the root's
// approvers entry bind it.
func TestOrgGrantNeedsALoggedApproval(t *testing.T) {
	g := newGrantOrg(t)
	if err := g.admit(t, nil); err == nil || !strings.Contains(err.Error(), "an issuer's signature admits nothing") {
		t.Fatalf("an issuer-signed grant with no approval: %v", err)
	}
	if err := g.admit(t, g.honest(t)); err != nil {
		t.Fatalf("ana's approval: %v", err)
	}
	// bob approving his own request, though the root named him.
	bobKey := newKey(t)
	bob2, _ := g.o.person(t, "bob-2", "bob@acme.com", "ci")
	bob2 = mint(t, leafWith(t, g.o, "bob-2", "bob@acme.com"), g.o.iss, bobKey.Public(), g.o.issKey)
	g.l.add(bob2)
	g.l.approvers("pg", "machine:db-1", "ana@acme.com", "bob@acme.com")
	_, err := g.l.take(g.o.ver)
	check(t, err)
	self := approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, bob2, bobKey)
	if err := g.admit(t, self); err == nil || !strings.Contains(err.Error(), "own request") {
		t.Fatalf("a self-approval: %v", err)
	}
	// The approval ends the grant, not the issuer's NotAfter.
	short := approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.at, g.ana, g.anaKey)
	if err := g.admit(t, short); err == nil {
		t.Fatal("a grant past the approval's end admitted under the issuer's later NotAfter")
	}
	gc := g.o.grantCert(t, g.bob, "person:bob@acme.com", "machine:db-1", "pg", g.until, g.honest(t))
	_, until, err := g.o.ver.CheckGrant(gc, g.o.iss, g.bob, g.bobChecked, g.self, []string{"pg"}, g.at)
	check(t, err)
	if until.After(g.until) {
		t.Fatalf("admitted until %s, past the approval's %s", until, g.until)
	}
	// A revoked grant (its serial on the issuer's CRL) is refused: deny.
	g.o.revoked = append(g.o.revoked, gc.SerialNumber)
	g.o.takeCRL(t, t0.Add(time.Second))
	if _, _, err := g.o.ver.CheckGrant(gc, g.o.iss, g.bob, g.bobChecked, g.self, []string{"pg"}, g.at); err == nil {
		t.Fatal("a grant on the CRL admitted")
	}
}

// leafWith is a leaf template of name for person in group ci.
func leafWith(t testing.TB, o *testOrg, name, person string) *x509.Certificate {
	c := leafTemplate(t, o.orgID, name, []string{"ci"}, t0)
	c.EmailAddresses = []string{person}
	return c
}

// A removal arriving mid-session (a newer log.jsonl, as a head exchange or
// the issuer's mailbox writes it) signals Changed and the session's next
// check refuses (MemberLog.tla SessionsAdmitted, mutant keep-session); a
// restart reads every entry back (SeenKept, mutant restart-forgets).
func TestOrgLogRemovalMidSessionAndRestart(t *testing.T) {
	o := newTestOrg(t, time.Now())
	d := t.TempDir()
	now := time.Now()
	o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web")
	cli := o.enrolDir(t, filepath.Join(d, "cli"), "cli", now, "db")
	_, srvPair, err := ReadPair(filepath.Join(d, "web"))
	srv := srvPair.Leaf
	check(t, err)
	l := o.memberLog(t)
	l.add(srv)
	l.add(cli)
	l.write(filepath.Join(d, "web"))
	web := load(t, filepath.Join(d, "web"))
	o.allow(t, web, "db")
	chain := []*x509.Certificate{cli, o.iss}
	if _, err := web.CheckClient(chain, []string{"svc"}, time.Now()); err != nil {
		t.Fatalf("a logged client: %v", err)
	}
	changed := web.Changed()
	l.remove(cli)
	l.write(filepath.Join(d, "web"))
	if ch, err := web.Reload(time.Now()); err != nil || !ch {
		t.Fatalf("Reload of the removal: %v %v", ch, err)
	}
	select {
	case <-changed:
	default:
		t.Fatal("a removal taken mid-session did not signal Changed")
	}
	if _, err := web.CheckClient(chain, []string{"svc"}, time.Now()); err == nil {
		t.Fatal("the removed client still admitted")
	}
	restarted := load(t, filepath.Join(d, "web"))
	o.allow(t, restarted, "db")
	if _, err := restarted.CheckClient(chain, []string{"svc"}, time.Now()); err == nil {
		t.Fatal("after a restart the removed client is admitted again")
	}
}
