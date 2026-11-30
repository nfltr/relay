// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The checkpoint rule (lane CHECKPOINT; spec/rootheld/MemberLog.tla
// Fresh, CpTakes, CheckpointBound): a serving machine admits no one once
// its newest checkpoint has lapsed, takes one only when it holds what it
// names, and keeps it across a restart.

import (
	"crypto"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// cpLife: the tests' checkpoint life (a leaf lives a day); any life up to
// orglog.MaxCheckpointLife is a signer's choice.
const cpLife = time.Hour

// short is the root's checkpoint of l's head at at, naming the CRL of
// issuers numbered issuers, with life cpLife.
func short(t testing.TB, l *memberLog, at time.Time, issuers *big.Int) []byte {
	t.Helper()
	c := orglog.NewCheckpoint(l.log, issuers, at)
	c.Life = int64(cpLife / time.Second)
	line, err := orglog.SignCheckpoint(l.o.rootKey, c)
	check(t, err)
	return line
}

// cpOrg is an organisation whose verifier holds ana's logged key, a fresh
// CRL and no checkpoint.
func cpOrg(t *testing.T) (*testOrg, *memberLog, *x509.Certificate) {
	t.Helper()
	o := newTestOrg(t, t0)
	o.takeCRL(t, t0)
	ana, _ := o.person(t, "ana-1", "ana@acme.com", "ci")
	l := o.memberLog(t)
	l.add(ana)
	if _, err := o.ver.TakeLog(l.lines()); err != nil {
		t.Fatal(err)
	}
	return o, l, ana
}

// No checkpoint, no admission; a checkpoint signed at t0 admits until t0
// plus its life (cpLife here), ends a session's Until there, and refuses from then: the
// clock is the verifier's own (mutant ignore-lapse).
func TestCheckpointLapseRefuses(t *testing.T) {
	o, l, ana := cpOrg(t)
	at := t0.Add(time.Minute)
	if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err == nil || !strings.Contains(err.Error(), "no checkpoint") {
		t.Fatalf("no checkpoint held: %v", err)
	}
	if took, err := o.ver.TakeCheckpoint(short(t, l, t0, nil), at); err != nil || !took {
		t.Fatalf("TakeCheckpoint: %v %v", took, err)
	}
	lapse := t0.Add(cpLife)
	o.takeCRL(t, lapse.Add(-10*time.Minute)) // the issuer's CRL is fresh throughout: the checkpoint alone refuses
	id, err := o.ver.Check(ana, o.iss, Peer{}, lapse.Add(-time.Second))
	if err != nil {
		t.Fatalf("a second before the lapse: %v", err)
	}
	if id.Until.After(lapse) {
		t.Fatalf("Until %s is after the checkpoint's lapse %s", id.Until, lapse)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, lapse); err == nil || !strings.Contains(err.Error(), "newest checkpoint") {
		t.Fatalf("at the lapse: %v, want lapsed", err)
	}
	if took, err := o.ver.TakeCheckpoint(short(t, l, lapse, nil), lapse); err != nil || !took {
		t.Fatalf("a renewal: %v %v", took, err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, lapse); err != nil {
		t.Fatalf("after a renewal: %v", err)
	}
	if took, _ := o.ver.TakeCheckpoint(short(t, l, t0, nil), lapse); took {
		t.Fatal("an older checkpoint replaced the newer one")
	}
}

// Moat row 19's shape: the root revokes the issuer; the relay and the
// issuer withhold the CRL of issuers from web. A checkpoint signed after
// the revocation names it, so web does not take it until it holds the CRL
// (then the issuer's leaves are refused); every checkpoint signed before
// has lapsed a life after it (MemberLog.tla CheckpointBound, mutant
// omit-removal's twin for the CRL of issuers).
func TestCheckpointWithheldIssuerRevocation(t *testing.T) {
	o, l, ana := cpOrg(t)
	if _, err := o.ver.TakeCheckpoint(short(t, l, t0, nil), t0); err != nil {
		t.Fatal(err)
	}
	revokedAt := t0.Add(10 * time.Minute)
	crl := o.issuersCRL(t, 1, revokedAt, nil, o.iss)
	after := short(t, l, revokedAt.Add(time.Minute), big.NewInt(1))
	if took, err := o.ver.TakeCheckpoint(after, revokedAt.Add(time.Minute)); took || err == nil || !strings.Contains(err.Error(), "does not hold yet") {
		t.Fatalf("a checkpoint naming a CRL of issuers web lacks: %v %v", took, err)
	}
	o.takeCRL(t, t0.Add(cpLife-time.Hour))
	if _, err := o.ver.Check(ana, o.iss, Peer{}, t0.Add(cpLife-time.Second)); err != nil {
		t.Fatalf("within the bound the withheld revocation is not yet refused (the residual): %v", err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, t0.Add(cpLife)); err == nil {
		t.Fatal("a life after the last checkpoint before the revocation, web still admits the revoked issuer's leaf")
	}
	check(t, o.ver.TakeIssuerCRL(crl))
	if took, err := o.ver.TakeCheckpoint(after, revokedAt.Add(time.Minute)); err != nil || !took {
		t.Fatalf("the checkpoint once web holds the CRL it names: %v %v", took, err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, revokedAt.Add(2*time.Minute)); err == nil || !strings.Contains(err.Error(), "revoked this issuer") {
		t.Fatalf("the revoked issuer's leaf under a fresh checkpoint: %v", err)
	}
}

// A checkpoint naming a head web lacks (a removal withheld from it) is not
// taken: the old one lapses (MemberLog.tla CpTakes, mutant
// renew-old-head's verifier side). Once web holds the removal, the
// checkpoint is taken and the removed key is refused.
func TestCheckpointNamesAWithheldRemoval(t *testing.T) {
	o, l, ana := cpOrg(t)
	if _, err := o.ver.TakeCheckpoint(short(t, l, t0, nil), t0); err != nil {
		t.Fatal(err)
	}
	l.remove(ana)
	after := short(t, l, t0.Add(time.Hour), nil)
	if took, err := o.ver.TakeCheckpoint(after, t0.Add(time.Hour)); took || err == nil {
		t.Fatalf("a checkpoint naming a removal web lacks: %v %v", took, err)
	}
	if _, err := o.ver.TakeLog(l.lines()); err != nil {
		t.Fatal(err)
	}
	if took, err := o.ver.TakeCheckpoint(after, t0.Add(time.Hour)); err != nil || !took {
		t.Fatalf("the checkpoint once web holds its head: %v %v", took, err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, t0.Add(2*time.Hour)); err == nil {
		t.Fatal("the removed key admitted")
	}
}

// The issuer's key signs no checkpoint (MemberLog.tla CheckpointSigner,
// mutant cp-any-signer); neither does a member machine.
func TestCheckpointOnlyRootOrAdmin(t *testing.T) {
	o, l, _ := cpOrg(t)
	for name, k := range map[string]crypto.Signer{"issuer": o.issKey, "recovery": l.rec, "machine": newKey(t)} {
		line, err := orglog.SignCheckpoint(k, orglog.NewCheckpoint(l.log, nil, t0))
		check(t, err)
		if took, err := o.ver.TakeCheckpoint(line, t0); took || err == nil {
			t.Errorf("the %s's checkpoint: %v %v", name, took, err)
		}
	}
}

// A machine keeps its checkpoint across a restart (CheckpointFile; the
// head exchange's KeepGossip writes it): Load reads it back.
func TestCheckpointKeptAcrossRestart(t *testing.T) {
	o := newTestOrg(t, t0)
	dir := filepath.Join(t.TempDir(), "web")
	o.enrolDir(t, dir, "web", time.Now(), "web")
	m := load(t, dir)
	if m.Verifier().Checkpoint() == nil {
		t.Fatal("Load took no checkpoint from its directory")
	}
	b, err := os.ReadFile(filepath.Join(dir, CheckpointFile))
	check(t, err)
	if string(b) != string(m.Verifier().Checkpoint()) {
		t.Fatal("the checkpoint held is not the file's")
	}
	if _, _, ok := m.Verifier().CheckpointTime(); !ok {
		t.Fatal("CheckpointTime: none valid")
	}
}
