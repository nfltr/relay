// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgmachine_test

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/org/orgmachine"
	"github.com/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/relay/org/orgpki"
)

// Each test names the property of relay spec/proverif/e2ee_tcp_org.pv or
// spec/enrol/Enrol.tla it enforces; testdata/mutants.txt plants the bug
// that makes it fail (scripts/go-mutants.sh, make
// test-go-mutants).

// allowDB is the organisation's access rules of these tests: group db may
// use every service of the machines of groups web and db (what an
// allow_group db service admitted before lane SA3).
func allowDB(t *testing.T, o *orgmachinetest.Org, now time.Time) {
	t.Helper()
	o.Allow(t, now, orgid.Rule{Who: "group:db", Where: "group:web", Service: orgid.AnyService},
		orgid.Rule{Who: "group:db", Where: "group:db", Service: orgid.AnyService})
}

func open(t *testing.T, dir string) *orgmachine.Machine {
	t.Helper()
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// session runs a TLS session of organisation mode over a pipe: the server
// serves srv's certificate and admits groups (as the relay agent's
// org.go does through agent.Org), the client is cli's ClientTLS to name.
// It returns the client's handshake error.
func session(t *testing.T, srv, cli *orgmachine.Machine, name string, groups ...string) error {
	t.Helper()
	return sessionTLS(t, srv, cli.ClientTLS(name, func([]*x509.Certificate, time.Time) {}), groups...)
}

// sessionTLS is session with the client's TLS config cfg.
func sessionTLS(t *testing.T, srv *orgmachine.Machine, cfg *tls.Config, groups ...string) error {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	s := tls.Server(a, &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return srv.Certificate() },
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := srv.CheckClient(cs.PeerCertificates, groups, time.Now())
			return err
		},
	})
	go func() { _ = s.Handshake(); _, _ = io.Copy(s, s) }()
	c := tls.Client(b, cfg)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		return err
	}
	// TLS 1.3: the server's refusal of the client arrives on the first read.
	if _, err := c.Write([]byte("x")); err != nil {
		return err
	}
	_, err := c.Read(make([]byte, 1))
	return err
}

// A client reaches only the machine it names (e2ee_tcp_org.pv queries
// 1, 3: mutants client-no-name-check, client-skips-check), and a service
// admits only its groups (query 8: no-group-check).
func TestNamedMachineAndGroup(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, filepath.Join(d, "web"), "web", now, "web")
	o.Enrol(t, filepath.Join(d, "eve"), "eve", now, "web")
	o.Enrol(t, filepath.Join(d, "cli"), "cli", now, "db")
	allowDB(t, o, now)
	web, eve, cli := open(t, filepath.Join(d, "web")), open(t, filepath.Join(d, "eve")), open(t, filepath.Join(d, "cli"))
	if err := session(t, web, cli, "web", "db"); err != nil {
		t.Fatalf("cli to web: %v", err)
	}
	if err := session(t, eve, cli, "web", "db"); err == nil {
		t.Error("the client took eve's certificate for web")
	} else if msg := err.Error(); !strings.Contains(msg, "the server is not machine web of the organisation: ") || strings.Contains(msg, "<machine>.<agent>") {
		t.Errorf("the refusal must name the machine and no retired dial form: %v", err)
	}
	if err := session(t, web, eve, "web", "db"); err == nil {
		t.Error("the service admitted eve, outside its group")
	}
}

// A group dial (<service>@<group>) reaches any machine whose certificate
// holds the group and no other, whatever its name (BIND:org.group, relay
// spec/proverif/e2ee_tcp.pv mutant group-dial-no-group-check); a revoked
// member is refused as on a machine dial.
func TestGroupDialChecksTheGroup(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, filepath.Join(d, "web-1"), "web-1", now, "web", "db")
	o.Enrol(t, filepath.Join(d, "web-2"), "web-2", now, "db")
	o.Enrol(t, filepath.Join(d, "eve"), "eve", now, "web")
	o.Enrol(t, filepath.Join(d, "cli"), "cli", now, "db")
	allowDB(t, o, now)
	cli := open(t, filepath.Join(d, "cli"))
	dial := func(srv string) error {
		var got []*x509.Certificate
		err := sessionTLS(t, open(t, filepath.Join(d, srv)), cli.GroupClientTLS("db", func(c []*x509.Certificate, _ time.Time) { got = c }), "db")
		if err == nil && (len(got) != 2 || got[0].Subject.CommonName != srv) {
			t.Errorf("admitted %v, want %s's chain", got, srv)
		}
		return err
	}
	for _, srv := range []string{"web-1", "web-2"} {
		if err := dial(srv); err != nil {
			t.Errorf("db to %s: %v", srv, err)
		}
	}
	if err := dial("eve"); err == nil || !strings.Contains(err.Error(), "not a machine of group db") {
		t.Errorf("db to eve, outside db: %v, want refused", err)
	}
	o.Revoke(t, "web-2", now.Add(time.Second))
	if _, err := cli.Reload(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := dial("web-2"); err == nil {
		t.Error("db to revoked web-2 admitted")
	}
}

// Another organisation's machine of the same name is refused: the chain
// is to this organisation's root (query 1, client-no-chain-check is
// orgpki's no-chain-check).
func TestOtherOrganisationRefused(t *testing.T) {
	now := time.Now()
	o, other := orgmachinetest.New(t, now), orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, filepath.Join(d, "cli"), "cli", now, "db")
	other.Enrol(t, filepath.Join(d, "web"), "web", now, "web")
	if err := session(t, open(t, filepath.Join(d, "web")), open(t, filepath.Join(d, "cli")), "web", "db"); err == nil {
		t.Error("the client took another organisation's web")
	}
}

// Reload takes a newer CRL and signals a change; a revoked client is then
// refused and a held session cut (Enrol.tla RevocationBound; mutant
// no-cut-on-update); one not revoked is held on.
func TestRevocationCutsHeldSession(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, filepath.Join(d, "web"), "web", now, "web")
	lost := o.Enrol(t, filepath.Join(d, "lost"), "lost", now, "db")
	keep := o.Enrol(t, filepath.Join(d, "cli"), "cli", now, "db")
	allowDB(t, o, now)
	web := open(t, filepath.Join(d, "web"))
	chain := func(c *x509.Certificate) []*x509.Certificate {
		crt, _ := web.Certificate()
		iss, _ := x509.ParseCertificate(crt.Certificate[1])
		return []*x509.Certificate{c, iss}
	}
	hold := func(c *x509.Certificate) <-chan struct{} {
		until, err := web.CheckClient(chain(c), []string{"db"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		cut := make(chan struct{})
		changed := web.Changed()
		go web.Hold(until, changed, func(now time.Time) (time.Time, error) {
			return web.CheckClient(chain(c), []string{"db"}, now)
		}, func() { close(cut) }, t.Context().Done())
		return cut
	}
	cutLost, cutKeep := hold(lost), hold(keep)
	o.Revoke(t, "lost", now.Add(time.Second))
	if changed, err := web.Reload(time.Now()); err != nil || !changed {
		t.Fatalf("Reload: changed %v, %v", changed, err)
	}
	select {
	case <-cutLost:
	case <-time.After(10 * time.Second):
		t.Fatal("the revoked client's session was not cut")
	}
	select {
	case <-cutKeep:
		t.Error("a client not revoked was cut")
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := web.CheckClient(chain(lost), []string{"db"}, time.Now()); err == nil {
		t.Error("the revoked client is still admitted")
	}
}

// A held session ends at its admission's until (Enrol.tla
// NoExpiredSession; mutant no-expiry-timer).
func TestHoldEndsAtUntil(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, d, "web", now, "web")
	m := open(t, d)
	cut := make(chan struct{})
	go m.Hold(time.Now().Add(200*time.Millisecond), m.Changed(), func(time.Time) (time.Time, error) { return time.Now().Add(time.Hour), nil },
		func() { close(cut) }, t.Context().Done())
	select {
	case <-cut:
	case <-time.After(10 * time.Second):
		t.Fatal("the session outlived its until")
	}
}

// Organisation mode never runs unenrolled (the refusal names the fix, nfltr
// org join: nfltr cat serve --ssh and the TCP clients show it), and a key others can
// read is refused.
func TestOpenFailsClosed(t *testing.T) {
	if _, err := orgmachine.Open(t.TempDir()); err == nil || !strings.Contains(err.Error(), "nfltr org join") {
		t.Errorf("Open of an empty directory: %v, want a refusal naming nfltr org join", err)
	}
	now := time.Now()
	d := t.TempDir()
	orgmachinetest.New(t, now).Enrol(t, d, "web", now, "web")
	if err := os.Chmod(filepath.Join(d, orgmachine.KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := orgmachine.Open(d); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("Open with a 0644 key: %v", err)
	}
}

// Install keeps only a certificate for the key the machine made for the
// request (Enrol.tla MachineHoldsItsKey, mutant install-stale-answer): an
// issuer's genuine certificate of another key is refused and the machine's
// files stay a matching pair.
func TestInstallRefusesAnotherKey(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := filepath.Join(t.TempDir(), "web")
	o.Enrol(t, dir, "web", now, "web")
	m := open(t, dir)
	cur, mine := m.Current()
	old := o.Enrol(t, filepath.Join(t.TempDir(), "web-2"), "web-2", now, "web").Raw // a genuine certificate of another key (renewals keep theirs: lane RH3)
	unlock, err := m.LockRenewal()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := m.Install(old, o.Issuer.Cert().Raw, nil, mine, now); !errors.Is(err, orgmachine.ErrNotForKey) {
		t.Fatalf("installed a certificate of another key: %v", err)
	}
	if _, err := m.Reload(now); err != nil {
		t.Fatalf("the files after a refused answer: %v", err)
	}
	if c, _ := m.Current(); !c.Equal(cur) {
		t.Fatal("the certificate changed")
	}
}

// A renewal comes with its own SSH host certificate: one for another
// machine's name is refused and the files stay as they were (mutant
// install-any-host-cert); the machine serves its own (HostSigner: its key,
// its principal, the issuer's signature).
func TestInstallChecksHostCert(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := filepath.Join(t.TempDir(), "web")
	o.Enrol(t, dir, "web", now, "web")
	other := o.Enrol(t, filepath.Join(t.TempDir(), "db"), "db", now, "db")
	m := open(t, dir)
	cur, curKey := m.Current()
	key, err := curKey, error(nil) // a renewal keeps the key the member log admits (lane RH3)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := o.Issuer.Renew(orgpki.NewRenewRequest(cur.Raw, curKey, csr), now)
	if err != nil {
		t.Fatal(err)
	}
	otherHost, err := o.Issuer.HostCert(other.Raw, now)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := m.LockRenewal()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := m.Install(der, o.Issuer.Cert().Raw, otherHost, key, now); err == nil {
		t.Fatal("installed a renewal with db's host certificate")
	}
	if _, err := m.Reload(now); err != nil {
		t.Fatalf("the files after a refused answer: %v", err)
	}
	if c, _ := m.Current(); !c.Equal(cur) {
		t.Fatal("the certificate changed")
	}
	host, err := o.Issuer.HostCert(der, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Install(der, o.Issuer.Cert().Raw, host, key, now); err != nil {
		t.Fatal(err)
	}
	s, err := m.HostSigner()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := s.PublicKey().(*ssh.Certificate)
	want := orgid.MachineDNS("web", m.OrgID())
	if !ok || len(c.ValidPrincipals) != 1 || c.ValidPrincipals[0] != want {
		t.Fatalf("host signer presents %v, want a certificate for %s", s.PublicKey().Type(), want)
	}
	ca, err := m.HostCA(now)
	if err != nil {
		t.Fatal(err)
	}
	if string(c.SignatureKey.Marshal()) != string(ca.Marshal()) {
		t.Fatal("the host certificate is not signed by the CA nfltr org trust would write")
	}
}

// A machine renews at half its certificate's lifetime, up to 10 % of it
// later (organisations.md; RenewDue; mutant renew-at-expiry).
func TestRenewDueAtHalfLife(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := filepath.Join(t.TempDir(), "web")
	leaf := o.Enrol(t, dir, "web", now, "web")
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	half := leaf.NotBefore.Add(life / 2)
	if due := open(t, dir).RenewDue(now); due.Before(half) || !due.Before(half.Add(life/10)) {
		t.Fatalf("renews %s into a %s certificate, want in [%s, %s)", due.Sub(leaf.NotBefore), life, life/2, life/2+life/10)
	}
}

// Organisation mode's clients take no session ticket: every session's
// handshake shows the server's certificate to VerifyConnection (mutant
// client-tickets-on).
func TestOrgClientTLSHasNoTickets(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := filepath.Join(t.TempDir(), "cli")
	o.Enrol(t, dir, "cli", now, "db")
	m, admitted := open(t, dir), func([]*x509.Certificate, time.Time) {}
	for name, cfg := range map[string]*tls.Config{"ClientTLS": m.ClientTLS("web", admitted), "GroupClientTLS": m.GroupClientTLS("web", admitted)} {
		if !cfg.SessionTicketsDisabled {
			t.Errorf("%s: session tickets on", name)
		}
	}
}

// A serving machine admits a client by the organisation's access rules
// (lane SA3; relay-server spec/GroupMirror.tla PeerRuleAdmits): none, no
// session; a rule for one service admits that one only, and a client whose
// group bears the service's name is no principal of it (the removed
// allow_group check); the status another process took (status.json) is
// read at Reload, and TakeStatus keeps the relay's copy there.
func TestMachineAdmitsByTheRules(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, filepath.Join(d, "web"), "web", now, "web")
	cli := o.Enrol(t, filepath.Join(d, "cli"), "cli", now, "db")
	pg := o.Enrol(t, filepath.Join(d, "pg"), "pg", now, "ci")
	web := open(t, filepath.Join(d, "web"))
	crt, _ := web.Certificate()
	iss, _ := x509.ParseCertificate(crt.Certificate[1])
	admit := func(m *orgmachine.Machine, c *x509.Certificate, svc string) error {
		_, err := m.CheckClient([]*x509.Certificate{c, iss}, []string{svc}, time.Now())
		return err
	}
	if err := admit(web, cli, "pg"); err == nil || !strings.Contains(err.Error(), "no access rule") {
		t.Fatalf("no rules: %v, want refused", err)
	}
	o.Allow(t, now.Add(time.Second), orgid.Rule{Who: "group:db", Where: "machine:web", Service: "pg"})
	if changed, err := web.Reload(time.Now()); err != nil || !changed {
		t.Fatalf("Reload: changed %v, %v", changed, err)
	}
	if err := admit(web, cli, "pg"); err != nil {
		t.Errorf("group db to pg: %v", err)
	}
	for what, c := range map[string]struct {
		c   *x509.Certificate
		svc string
	}{"another service": {cli, "ssh"}, "the machine named pg": {pg, "pg"}} {
		if err := admit(web, c.c, c.svc); err == nil {
			t.Errorf("%s admitted", what)
		}
	}
	// The relay's copy of a newer status is taken and kept for the next
	// process of the machine.
	old, err := os.ReadFile(filepath.Join(d, "web", orgmachine.StatusFile))
	if err != nil {
		t.Fatal(err)
	}
	o.Allow(t, now.Add(2*time.Second))
	st, err := o.Issuer.SignedStatus(now.Add(2 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := json.Marshal(st)
	// Only TakeStatus brings it to the next process: the file holds the
	// previous status again.
	if err := os.WriteFile(filepath.Join(d, "web", orgmachine.StatusFile), old, 0o600); err != nil {
		t.Fatal(err)
	}
	if took, err := web.TakeStatus(msg, time.Now()); err != nil || !took {
		t.Fatalf("the relay's newer status: took %v, %v", took, err)
	}
	if took, _ := web.TakeStatus(msg, time.Now()); took {
		t.Error("the same status taken twice")
	}
	// Kept whole: a new process takes it (marks.json alone would only
	// refuse the older file, admitting no one; lane SECFIX).
	if got, _ := os.ReadFile(filepath.Join(d, "web", orgmachine.StatusFile)); !bytes.Equal(got, msg) {
		t.Error("status.json is not the status taken")
	}
	if err := admit(web, cli, "pg"); err == nil {
		t.Error("admitted by a rule the newer status dropped")
	}
	if err := admit(open(t, filepath.Join(d, "web")), cli, "pg"); err == nil {
		t.Error("a new process of web admitted by the rules dropped")
	}
}

// The access rules end with the root that signed them (lane SECFIX, review
// S5; relay-server spec/GroupMirror.tla RulesFollowRotation): a rotation
// drops status.json, so no process of the machine takes the old root's
// rules again (client/orgid TestAccessRulesEndAtRootRotation: they admit no
// one under the new root).
func TestMachineRulesEndAtRootRotation(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, filepath.Join(d, "web"), "web", now, "web")
	web := open(t, filepath.Join(d, "web"))
	o.Allow(t, now.Add(time.Second), orgid.Rule{Who: "group:db", Where: "machine:web", Service: "pg"})
	if changed, err := web.Reload(time.Now()); err != nil || !changed {
		t.Fatalf("Reload: changed %v, %v", changed, err)
	}
	status := filepath.Join(d, "web", orgmachine.StatusFile)
	if _, err := os.Stat(status); err != nil {
		t.Fatal(err)
	}
	if took, err := web.TakeRotation(o.Rotate(t, now.Add(time.Minute)).Raw); !took || err != nil {
		t.Fatalf("rotation: %v %v", took, err)
	}
	if _, err := os.Stat(status); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s after the rotation: %v, want gone", orgmachine.StatusFile, err)
	}
}

// A fresh process takes no list older than the newest the machine took
// (orgid.MarksFile; lane SECFIX, review S10): crl.der put back to an
// older one (a backup, another process) leaves a revoked client refused.
func TestMachineMarksHoldAcrossARestart(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	o.Enrol(t, filepath.Join(d, "web"), "web", now, "web")
	lost := o.Enrol(t, filepath.Join(d, "lost"), "lost", now, "db")
	allowDB(t, o, now)
	crl := filepath.Join(d, "web", orgmachine.CRLFile)
	old, err := os.ReadFile(crl)
	if err != nil {
		t.Fatal(err)
	}
	web := open(t, filepath.Join(d, "web"))
	o.Revoke(t, "lost", now.Add(time.Second))
	if changed, err := web.Reload(time.Now()); err != nil || !changed {
		t.Fatalf("Reload: %v %v", changed, err)
	}
	crt, _ := web.Certificate()
	iss, _ := x509.ParseCertificate(crt.Certificate[1])
	if _, err := web.CheckClient([]*x509.Certificate{lost, iss}, []string{"db"}, time.Now()); err == nil {
		t.Fatal("a revoked client admitted")
	}
	if err := os.WriteFile(crl, old, 0o600); err != nil {
		t.Fatal(err)
	}
	again := open(t, filepath.Join(d, "web"))
	if _, err := again.CheckClient([]*x509.Certificate{lost, iss}, []string{"db"}, time.Now()); err == nil {
		t.Error("a fresh process took the older crl.der and admitted the revoked client")
	}
}

// RenewDue is the earlier of the two certificates' half lives (up to a
// tenth later), so a machine renews both before ssh would refuse it
// (spec/enrol/CertRide.tla HostRideOutage): the host certificate's
// (orgpki.HostLife, 24 h) comes first once a machine certificate lives
// longer (step B).
func TestRenewDueAtTheHostCertsHalfLife(t *testing.T) {
	now := time.Now()
	d := t.TempDir()
	leaf := orgmachinetest.New(t, now).Enrol(t, d, "web", now, "web")
	m, err := orgmachine.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	// The host certificate lives from NotBefore, which is backdated before
	// its issue, so a little longer than HostLife: bound by its own life,
	// not HostLife (a serial spread of 996..999 failed the HostLife bound).
	signer, err := m.HostSigner()
	if err != nil {
		t.Fatal(err)
	}
	host := signer.PublicKey().(*ssh.Certificate)
	if host.ValidAfter != uint64(leaf.NotBefore.Unix()) { // #nosec G115 -- a certificate's time
		t.Fatalf("host certificate from %d, want the machine certificate's NotBefore %d", host.ValidAfter, leaf.NotBefore.Unix())
	}
	life := time.Duration(host.ValidBefore-host.ValidAfter) * time.Second // #nosec G115 -- a checked certificate's life
	if life < orgpki.HostLife || life > orgpki.HostLife+time.Hour {
		t.Fatalf("host certificate lives %s, want about HostLife (%s)", life, orgpki.HostLife)
	}
	due := m.RenewDue(now).Sub(leaf.NotBefore)
	if due < life/2 || due > life/2+life/10 {
		t.Fatalf("due %s after NotBefore, want the host certificate's half life (%s to %s)", due, life/2, life/2+life/10)
	}
}

// Install refuses the certificate the machine holds and one that ends
// before it (an old answer the relay hands back under a new request's id:
// under a member log a renewal keeps its key, lane RH3), and installs a
// newer one.
func TestInstallRefusesAnOldAnswer(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := filepath.Join(t.TempDir(), "web")
	o.Enrol(t, dir, "web", now, "web")
	m := open(t, dir)
	cur, key := m.Current()
	renew := func(at time.Time) []byte {
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		der, err := o.Issuer.Renew(orgpki.NewRenewRequest(cur.Raw, key, csr), at)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	older, newer := renew(now.Add(-time.Minute)), renew(now.Add(time.Minute))
	unlock, err := m.LockRenewal()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	host := func(der []byte) []byte {
		h, err := o.Issuer.HostCert(der, now)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	for what, der := range map[string][]byte{"the certificate held": cur.Raw, "an older one": older} {
		if err := m.Install(der, o.Issuer.Cert().Raw, host(der), key, now); !errors.Is(err, orgmachine.ErrNotNewer) {
			t.Fatalf("%s installed: %v", what, err)
		}
	}
	if err := m.Install(newer, o.Issuer.Cert().Raw, host(newer), key, now); err != nil {
		t.Fatalf("a newer one: %v", err)
	}
}
