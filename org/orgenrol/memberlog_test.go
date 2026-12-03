// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The member log over the relay (memberlog.go; lane RH3).

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/appenrol"
	"github.com/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
	"github.com/nfltr/relay/org/orgissuer"
	"github.com/nfltr/relay/org/orgmachine"
	"github.com/nfltr/relay/org/orgpki"
)

// logFleet is an issuer service whose member log the root began over the
// relay (SendLog of its genesis), and the root's pinned copy.
type logFleet struct {
	relay *relay
	org   *org
	clk   *clock
	ctx   context.Context
	log   *orglog.Log

	keys      *machineKeys // the issuer's A2A root (Service.MachineKey); nil: none
	machineOf func(context.Context, string) (string, error)
}

func newLogFleet(t *testing.T) *logFleet { return newLogFleetWith(t, nil) }

// newLogFleetWith is newLogFleet with prep run before the issuer serves.
func newLogFleetWith(t *testing.T, prep func(*logFleet)) *logFleet {
	t.Helper()
	clk := &clock{t: time.Now().Truncate(time.Second)}
	f := &logFleet{relay: newRelay(), org: newOrg(t, clk.Now()), clk: clk}
	if prep != nil {
		prep(f)
	}
	var mk func(string, string, time.Time) (string, []byte, error)
	if f.keys != nil {
		mk = f.keys.make
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.ctx = ctx
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Service{Mailbox: f.relay, Dir: f.org.dir, Logger: quiet(), Now: clk.Now, Wait: 50 * time.Millisecond, MachineKey: mk, MachineOf: f.machineOf}.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	r1, _, _ := ed25519.GenerateKey(rand.Reader)
	r2, _, _ := ed25519.GenerateKey(rand.Reader)
	g, err := orgpki.MemberLogGenesis(f.org.rootKey, f.org.id, "test", [2]crypto.PublicKey{r1, r2}, clk.Now())
	check(t, err)
	if a, err := SendLog(ctx, f.relay, f.org.id, g, hang); err != nil || !a.Appended {
		t.Fatalf("genesis: %v %+v", err, a)
	}
	eventually(t, "the issuer publishes the log", func() bool {
		l, err := ReadLog(ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		f.log = l
		return err == nil && l != nil
	})
	f.append(t, f.log, orglog.OpPersonAdd, orglog.PersonAdd{Email: "owner@example.com"})
	f.checkpoint(t)
	return f
}

// checkpoint has the root sign a checkpoint of l's head now and the issuer
// carry it (SendCheckpoint; lane CHECKPOINT: a machine with none admits no
// one).
func (f *logFleet) checkpoint(t *testing.T) {
	t.Helper()
	cp, err := orglog.SignCheckpoint(f.org.rootKey, orglog.NewCheckpoint(f.log, nil, f.clk.Now()))
	check(t, err)
	check(t, SendCheckpoint(f.ctx, f.relay, f.org.id, cp, hang))
}

// append has the root sign op on l's head and the issuer append it.
func (f *logFleet) append(t *testing.T, l *orglog.Log, op string, body any) int {
	t.Helper()
	signs := 0
	check(t, Append(f.ctx, f.relay, f.org.id, l, func(prev string, n uint64) ([]byte, error) {
		signs++
		return orgpki.SignLogEntry(f.org.rootKey, orgpki.LogID(l), prev, n, op, body, f.clk.Now())
	}, hang))
	return signs
}

func (f *logFleet) code(t *testing.T, groups ...string) ed25519.PrivateKey {
	t.Helper()
	pub, ck, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	k, err := orglog.EncodeKey(pub)
	check(t, err)
	f.append(t, f.log, orglog.OpCode, orglog.Code{Key: k, Person: "owner@example.com", Groups: groups, Expires: f.clk.Now().Add(time.Hour).Format(time.RFC3339)})
	return ck
}

// TestJoinByCodeKeepsTheLog: a machine redeems a root-signed code over the
// relay: the issuer appends its redeem entry and certifies its key; the
// machine keeps the log the answer carries (log.jsonl, 0600), which admits
// it, and opens.
func TestJoinByCodeKeepsTheLog(t *testing.T) {
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "machine")
	j, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	check(t, err)
	if c := j.Cert; c.Subject.CommonName != "db-1" || !slices.Equal(c.Subject.OrganizationalUnit, []string{"db"}) {
		t.Fatalf("leaf %s %v", c.Subject.CommonName, c.Subject.OrganizationalUnit)
	}
	fi, err := os.Stat(filepath.Join(dir, orgmachine.LogFile))
	check(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("log.jsonl mode %v", fi.Mode().Perm())
	}
	m, err := orgmachine.Open(dir)
	check(t, err)
	if !m.HoldsLog() {
		t.Fatal("the machine holds no log")
	}
	if j.MachineKey != nil {
		t.Fatalf("an issuer without an A2A root sealed key %s", j.KeyID)
	}
}

// TestJoinByCodeTakesItsA2AKey (lane ADMINANY2; smoke-test-org-enrol's
// a2a-machine.key): on the A2A root holder's issuer a code's redeem is
// answered with the machine's A2A key, as a token's enrolment is
// (a2a_keytransfer.pv Token: the seal to the certified key, signed with
// the redeem entry), and the machine opens it.
func TestJoinByCodeTakesItsA2AKey(t *testing.T) {
	acct := &account{id: map[string]string{"db-1": web1}}
	f := newLogFleetWith(t, func(f *logFleet) {
		f.keys = &machineKeys{made: map[string]bool{}, names: map[string]string{}}
		f.machineOf = acct.of
		f.relay.from = web1
	})
	pins := f.org.pins
	pins.MachineID = web1
	j, err := JoinByCode(f.ctx, f.relay, filepath.Join(t.TempDir(), "machine"), pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	check(t, err)
	if j.KeyID != web1+".1" || string(j.MachineKey) != "km of "+web1 {
		t.Fatalf("machine key %q %q, want %s.1", j.KeyID, j.MachineKey, web1)
	}
}

// TestAppendCatchesUpAStaleCopy: two signers on one head: the second is
// answered with the first's entry, merges it and signs again on the new
// head (People.tla Stale; root-held membership section 4, "a stale copy
// at a signer").
func TestAppendCatchesUpAStaleCopy(t *testing.T) {
	f := newLogFleet(t)
	other, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
	check(t, err)
	if n := f.append(t, f.log, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"}); n != 1 {
		t.Fatalf("signed %d times on a current copy", n)
	}
	if n := f.append(t, other, orglog.OpPersonAdd, orglog.PersonAdd{Email: "bob@example.com"}); n != 2 {
		t.Fatalf("signed %d times on a stale copy, want 2 (caught up once)", n)
	}
	if st := other.State(); len(st.Persons) != 3 {
		t.Fatalf("the caught-up copy holds %v", st.Persons)
	}
}

// TestAppendCatchesUpWhileOthersWin: a signer whose post loses to another
// signer's on every one of its first 8 tries still appends: each stale
// answer carries the winner's entry, so the log moves on every round and
// the catch-ups are bounded by that progress, not a count (the org-enrol
// smoke's 20 machines redeeming at once, lane ADMINANY; before, 5 tries).
func TestAppendCatchesUpWhileOthersWin(t *testing.T) {
	f := newLogFleet(t)
	other, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
	check(t, err)
	signs := 0
	check(t, Append(f.ctx, f.relay, f.org.id, other, func(prev string, n uint64) ([]byte, error) {
		signs++
		if signs <= 8 { // another signer wins the head first
			f.append(t, f.log, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("p%d@example.com", signs)})
		}
		return orgpki.SignLogEntry(f.org.rootKey, orgpki.LogID(other), prev, n, orglog.OpPersonAdd, orglog.PersonAdd{Email: "late@example.com"}, f.clk.Now())
	}, hang))
	if signs != 9 {
		t.Fatalf("signed %d times, want 9", signs)
	}
}

// TestSendLogRefusesAnUnsignedEntry: an entry no signer with the
// authority signed is refused (the issuer is no authority).
func TestSendLogRefusesAnUnsignedEntry(t *testing.T) {
	f := newLogFleet(t)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	h, n := f.log.Head()
	line, err := orgpki.SignLogEntry(k, orgpki.LogID(f.log), h, n, orglog.OpPersonAdd, orglog.PersonAdd{Email: "eve@example.com"}, f.clk.Now())
	check(t, err)
	if _, err := SendLog(f.ctx, f.relay, f.org.id, line, hang); !errors.Is(err, orgpki.ErrRefused) {
		t.Fatalf("an entry of a key the log names no signer: %v", err)
	}
}

// TestKeeperFollowsTheLogAndRenewsIntoItsGroups: a root-signed move of a
// machine reaches its log.jsonl through the issuer's mailbox, and the
// machine's renewal (its own key: the one the log admits) carries the
// new groups.
func TestKeeperFollowsTheLogAndRenewsIntoItsGroups(t *testing.T) {
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "machine")
	j, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	c := j.Cert
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	k := Keeper{Mailbox: f.relay, Machine: m, Logger: quiet(), Now: f.clk.Now, AnswerWait: hang, RetryWait: 10 * time.Millisecond, FollowEvery: 100 * time.Millisecond}
	keep(t, f.ctx, k)
	key, err := orglog.KeyID(c.PublicKey)
	check(t, err)
	f.append(t, f.log, orglog.OpMachineMove, orglog.MachineMove{Key: key, Groups: []string{"web"}})
	eventually(t, "the machine's log takes the move", func() bool {
		b, _ := os.ReadFile(filepath.Join(dir, orgmachine.LogFile))
		return bytes.Contains(b, []byte(`"op":"machine-move"`))
	})
	f.clk.Add(17 * time.Hour)
	check(t, k.renew(f.ctx, ""))
	cur, _ := m.Current()
	if !slices.Equal(cur.Subject.OrganizationalUnit, []string{"web"}) || !cur.PublicKey.(ed25519.PublicKey).Equal(c.PublicKey) {
		t.Fatalf("renewed into %v (same key %v)", cur.Subject.OrganizationalUnit, cur.PublicKey.(ed25519.PublicKey).Equal(c.PublicKey))
	}
}

// TestJoinSignInUnderTheLog: under a member log a person's device joins
// by the invite the root logged: the invite's key signs the device's join
// entry, the issuer appends it for the person the IdP signed in, and the
// leaf names the log's person and machine; another person's sign-in with
// the invite is refused (People.tla SignJoin, AppendJoin).
func TestJoinSignInUnderTheLog(t *testing.T) {
	f := newLogFleet(t)
	idp := idptest.New("alice@example.com")
	defer idp.Close()
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		check(t, iss.AddSignInRule(orgpki.SignInRule{ID: "people", Issuer: idp.URL, ClientIDs: []string{"send-desktop"}, App: "send", Groups: []string{"web"}}, f.clk.Now()))
	})
	invite, ipub, err := orgpki.NewInvite(f.org.id)
	check(t, err)
	ik, err := orglog.EncodeKey(ipub)
	check(t, err)
	f.append(t, f.log, orglog.OpInvite, orglog.Invite{Key: ik, Email: "alice@example.com", Expires: f.clk.Now().Add(time.Hour).Format(time.RFC3339)})
	kr, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	_, ko, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	nonce, err := appenrol.Nonce(kr.Public(), ko.Public())
	check(t, err)
	pins := f.org.pins
	pins.Name = "send-" // the first free send-<n> of the log
	c, err := JoinSignIn(f.ctx, f.relay, filepath.Join(t.TempDir(), "device"), pins, f.org.id, "people", idp.Token(idp.Claims("send-desktop", nonce)), invite, ko, kr.Public(), hang, f.clk.Now)
	check(t, err)
	if c.Subject.CommonName != "send-1" || !slices.Equal(c.EmailAddresses, []string{"alice@example.com"}) {
		t.Fatalf("certificate %s for %v", c.Subject.CommonName, c.EmailAddresses)
	}
	invite2, ipub2, err := orgpki.NewInvite(f.org.id)
	check(t, err)
	ik2, err := orglog.EncodeKey(ipub2)
	check(t, err)
	f.append(t, f.log, orglog.OpInvite, orglog.Invite{Key: ik2, Email: "carol@example.com", Expires: f.clk.Now().Add(time.Hour).Format(time.RFC3339)})
	_, ko2, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	nonce2, err := appenrol.Nonce(kr.Public(), ko2.Public())
	check(t, err)
	pins.Name = "alice-2"
	if _, err := JoinSignIn(f.ctx, f.relay, filepath.Join(t.TempDir(), "device2"), pins, f.org.id, "people", idp.Token(idp.Claims("send-desktop", nonce2)), invite2, ko2, kr.Public(), hang, f.clk.Now); err == nil {
		t.Fatal("alice joined with carol's invite")
	}
}

// TestJoinSignInOnAStaleCopyOfTheLog: the relay's copy of the log lags the
// issuer's (it publishes on its next pass; here the publish of the invite
// is lost), so the device signs its join on an older head: the issuer's
// refusal carries the newer entries and the device signs again on the
// head and joins (People.tla Stale). Before lane ENROLTRACE a sign-in's
// refusal carried none and the join failed "not on the log's head"
// (TestJoinSignInUnderTheLog's intermittent red under load).
func TestJoinSignInOnAStaleCopyOfTheLog(t *testing.T) {
	f := newLogFleet(t)
	idp := idptest.New("alice@example.com")
	defer idp.Close()
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		check(t, iss.AddSignInRule(orgpki.SignInRule{ID: "people", Issuer: idp.URL, ClientIDs: []string{"send-desktop"}, App: "send", Groups: []string{"web"}}, f.clk.Now()))
	})
	f.relay.mu.Lock()
	f.relay.drop = func(box string, _ []byte) bool { return box == orgpki.MemberLogMailbox(f.org.id) }
	f.relay.mu.Unlock()
	invite, ipub, err := orgpki.NewInvite(f.org.id)
	check(t, err)
	ik, err := orglog.EncodeKey(ipub)
	check(t, err)
	f.append(t, f.log, orglog.OpInvite, orglog.Invite{Key: ik, Email: "alice@example.com", Expires: f.clk.Now().Add(time.Hour).Format(time.RFC3339)})
	kr, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	_, ko, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	nonce, err := appenrol.Nonce(kr.Public(), ko.Public())
	check(t, err)
	pins := f.org.pins
	pins.Name = "send-"
	c, err := JoinSignIn(f.ctx, f.relay, filepath.Join(t.TempDir(), "device"), pins, f.org.id, "people", idp.Token(idp.Claims("send-desktop", nonce)), invite, ko, kr.Public(), hang, f.clk.Now)
	check(t, err)
	if c.Subject.CommonName != "send-1" {
		t.Fatalf("certificate %s", c.Subject.CommonName)
	}
}

// holdLog gives the fleet's machine a member log the root signed admitting
// its token-enrolled key (the issuer of these fixtures sequences none):
// lane RH3's verifier admits no one without one. rotate appends the
// recovery key's rotate entry to it.
func (f *fleet) holdLog(t *testing.T) {
	t.Helper()
	if f.log != nil {
		return
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	g, err := orgpki.MemberLogGenesis(f.org.rootKey, f.org.id, "test", [2]crypto.PublicKey{f.org.recKey.Public(), other.Public()}, f.clk.Now())
	check(t, err)
	e, err := orglog.Parse(g)
	check(t, err)
	f.log = orglog.New(e.ID())
	check(t, f.log.Merge(g))
	c := f.joined.Cert
	key, err := orglog.EncodeKey(c.PublicKey)
	check(t, err)
	f.logSign(t, f.org.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: "owner@example.com"})
	f.logSign(t, f.org.rootKey, orglog.OpMachineAdd, orglog.MachineAdd{Key: key, Machine: c.Subject.CommonName, Person: "owner@example.com", Groups: append([]string{}, c.Subject.OrganizationalUnit...)})
}

func (f *fleet) logSign(t *testing.T, s crypto.Signer, op string, body any) {
	t.Helper()
	h, n := f.log.Head()
	line, err := orgpki.SignLogEntry(s, orgpki.LogID(f.log), h, n, op, body, f.clk.Now())
	check(t, err)
	check(t, f.log.Append(line, f.clk.Now()))
	check(t, os.WriteFile(filepath.Join(f.dir, orgmachine.LogFile), append(bytes.Join(f.log.Lines(), []byte("\n")), '\n'), 0o600))
	cp, err := orglog.SignCheckpoint(f.org.rootKey, orglog.NewCheckpoint(f.log, nil, f.clk.Now())) // lane CHECKPOINT: with none it admits no one
	check(t, err)
	check(t, os.WriteFile(filepath.Join(f.dir, orgid.CheckpointFile), cp, 0o600))
	if f.m != nil {
		_, err := f.m.Reload(f.clk.Now())
		check(t, err)
	}
}

// TestServiceTakesAnotherProcesssAppend: an entry another process on the
// issuer's machine appends to the member log under the directory's lock
// (nfltr org token's code) is the serving issuer's head next: an entry
// signed on it is appended, not refused as stale, and the log published.
func TestServiceTakesAnotherProcesssAppend(t *testing.T) {
	f := newLogFleet(t)
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		ch := iss.MemberLog()
		last, err := orglog.Parse(ch[len(ch)-1])
		check(t, err)
		line, err := orgpki.SignLogEntry(f.org.rootKey, orgpki.LogID(f.log), last.ID(), last.N, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"}, f.clk.Now())
		check(t, err)
		_, err = iss.AppendLog(line, f.clk.Now())
		check(t, err)
	})
	eventually(t, "the issuer publishes the other process's entry", func() bool {
		l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		if err != nil || l == nil {
			return false
		}
		_, ok := l.State().Persons["ana@example.com"]
		return ok
	})
	l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
	check(t, err)
	f.append(t, l, orglog.OpPersonAdd, orglog.PersonAdd{Email: "bob@example.com"})
}

// TestTrustTakesThePublishedLog: the root holder's view of the
// organisation (Trust: a machine it keys under it) holds the log the
// issuer published, so it admits a logged machine (lane RH3: a verifier
// holding no log admits no one).
func TestTrustTakesThePublishedLog(t *testing.T) {
	f := newLogFleet(t)
	j, err := JoinByCode(f.ctx, f.relay, filepath.Join(t.TempDir(), "machine"), f.org.pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	c := j.Cert
	check(t, err)
	eventually(t, "the issuer publishes the redeem", func() bool {
		l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		return err == nil && l != nil && len(l.State().Machines) == 1
	})
	ver, err := Trust(f.ctx, f.relay, f.org.id, f.org.pins, hang, f.clk.Now)
	check(t, err)
	var iss *x509.Certificate
	f.org.do(t, func(i *orgpki.Issuer, _ *orgissuer.Store) { iss = i.Cert() })
	if _, err := ver.Check(c, iss, orgid.Peer{Name: "db-1"}, f.clk.Now()); err != nil {
		t.Fatalf("the root holder's view refuses a logged machine: %v", err)
	}
}

// TestIssuerCarriesTheCheckpoint (lane CHECKPOINT): the issuer carries the
// root's checkpoint, never signs one: a join's answer brings it (the
// machine's checkpoint file), the log's mailbox publishes it, and one its
// log does not support (the issuer's own key, a stranger's) is refused.
func TestIssuerCarriesTheCheckpoint(t *testing.T) {
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "machine")
	_, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	check(t, err)
	held, err := os.ReadFile(filepath.Join(dir, orgid.CheckpointFile))
	check(t, err)
	if _, err := orglog.ParseCheckpoint(held); err != nil {
		t.Fatalf("the join's checkpoint: %v", err)
	}
	_, cp, err := ReadLogCheckpoint(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), hang)
	check(t, err)
	if !bytes.Equal(cp, held) {
		t.Fatal("the log's mailbox carries another checkpoint than the join's")
	}
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	forged, err := orglog.SignCheckpoint(stranger, orglog.NewCheckpoint(f.log, nil, f.clk.Now().Add(time.Hour)))
	check(t, err)
	if err := SendCheckpoint(f.ctx, f.relay, f.org.id, forged, hang); !errors.Is(err, orgpki.ErrRefused) {
		t.Fatalf("a stranger's checkpoint: %v, want refused", err)
	}
}

// TestAdminMachineRenewsTheCheckpoint (lane CHECKPOINT, MemberLog.tla
// Renew): a machine the root delegated as an admin signs a new checkpoint
// once the one it holds is 3 days old, the issuer carries it and the
// machine holds it; before then, and on a machine that is no admin, none.
func TestAdminMachineRenewsTheCheckpoint(t *testing.T) {
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "adm")
	j, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "adm-1", hang, f.clk.Now)
	c := j.Cert
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	if renewed, err := RenewCheckpoint(f.ctx, f.relay, m, f.clk.Now().Add(orglog.CheckpointRenew), hang); err != nil || renewed {
		t.Fatalf("a machine that is no admin: %v %v", renewed, err)
	}
	key, err := orglog.EncodeKey(c.PublicKey)
	check(t, err)
	f.append(t, f.log, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "owner@example.com", Machine: "adm-1"})
	eventually(t, "the machine takes the delegation", func() bool {
		l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		if err != nil || l == nil || len(l.State().Admins) == 0 {
			return false
		}
		_, err = m.TakeGossip(l.Lines(), nil, nil)
		return err == nil
	})
	at, _, ok := m.Verifier().CheckpointTime()
	if !ok {
		t.Fatal("the machine holds no checkpoint")
	}
	if renewed, err := RenewCheckpoint(f.ctx, f.relay, m, at.Add(orglog.CheckpointRenew-time.Minute), hang); err != nil || renewed {
		t.Fatalf("before 3 days: %v %v", renewed, err)
	}
	later := at.Add(orglog.CheckpointRenew)
	if renewed, err := RenewCheckpoint(f.ctx, f.relay, m, later, hang); err != nil || !renewed {
		t.Fatalf("at 3 days: %v %v", renewed, err)
	}
	if got, _, _ := m.Verifier().CheckpointTime(); !got.Equal(later) {
		t.Fatalf("the machine holds a checkpoint of %s, want %s", got, later)
	}
	_, cp, err := ReadLogCheckpoint(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), hang)
	check(t, err)
	if p, err := orglog.ParseCheckpoint(cp); err != nil || !p.Time().Equal(later) {
		t.Fatalf("the issuer carries %v %v, want the admin's renewal", p, err)
	}
}

// TestCheckpointWarning: from 5 days the keeper and nfltr org status warn
// that the machine stops admitting at the lapse.
func TestCheckpointWarning(t *testing.T) {
	at := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	until := at.Add(orglog.MaxCheckpointLife)
	if w := CheckpointWarning(at, until, at.Add(orglog.CheckpointWarn-time.Second)); w != "" {
		t.Fatalf("before 5 days: %q", w)
	}
	if w := CheckpointWarning(at, until, at.Add(orglog.CheckpointWarn)); !strings.Contains(w, "2026-12-07T00:00:00Z") {
		t.Fatalf("at 5 days: %q", w)
	}
}

// A renew-only keeper (orgenrol.Keeper.RenewOnly: an admin machine whose
// nfltr up serves nothing, its daemon's) still renews the member log's
// checkpoint, or every machine of the organisation would admit no one 7
// days on.
func TestRenewOnlyKeeperOfAnAdminRenewsTheCheckpoint(t *testing.T) {
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "adm")
	j, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "adm-1", hang, f.clk.Now)
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	key, err := orglog.EncodeKey(j.Cert.PublicKey)
	check(t, err)
	f.append(t, f.log, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "owner@example.com", Machine: "adm-1"})
	eventually(t, "the machine takes the delegation", func() bool {
		l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		if err != nil || l == nil || len(l.State().Admins) == 0 {
			return false
		}
		_, err = m.TakeGossip(l.Lines(), nil, nil)
		return err == nil
	})
	at, _, ok := m.Verifier().CheckpointTime()
	if !ok {
		t.Fatal("the machine holds no checkpoint")
	}
	f.clk.Add(orglog.CheckpointRenew)
	keep(t, f.ctx, Keeper{Mailbox: f.relay, Machine: m, Logger: quiet(), Now: f.clk.Now, AnswerWait: hang, RenewOnly: true})
	eventually(t, "the renew-only keeper renews the checkpoint", func() bool {
		got, _, _ := m.Verifier().CheckpointTime()
		return got.After(at)
	})
}
