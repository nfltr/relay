// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func cpLine(t testing.TB, s crypto.Signer, c Checkpoint) []byte {
	t.Helper()
	line, err := SignCheckpoint(s, c)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func cpCheck(l *Log, line []byte) error {
	c, err := ParseCheckpoint(line)
	if err != nil {
		return err
	}
	return l.CheckCheckpoint(c)
}

// TestCheckpointSigners: the root and a delegated admin sign checkpoints;
// the issuer, a machine, a one-shot key, an undelegated admin and the
// rotated-out root do not (MemberLog.tla CheckpointSigner, mutant
// cp-any-signer).
func TestCheckpointSigners(t *testing.T) {
	f := newOrg(t)
	c := NewCheckpoint(f.log, nil, t0)
	for name, s := range map[string]crypto.Signer{"root": kRoot, "admin": kAdmin} {
		if err := cpCheck(f.log, cpLine(t, s, c)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, s := range map[string]crypto.Signer{"issuer": kIss, "machine": kAna, "recovery": kRec1} {
		if err := cpCheck(f.log, cpLine(t, s, c)); !errors.Is(err, ErrCheckpoint) {
			t.Errorf("%s: %v, want ErrCheckpoint", name, err)
		}
	}
	admin := cpLine(t, kAdmin, c)
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	if err := cpCheck(f.log, admin); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("an undelegated admin's checkpoint, signed before: %v, want ErrCheckpoint", err)
	}
	root := cpLine(t, kRoot, NewCheckpoint(f.log, nil, t0))
	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	if err := cpCheck(f.log, root); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("the rotated-out root's checkpoint: %v, want ErrCheckpoint", err)
	}
	if err := cpCheck(f.log, cpLine(t, kRoot2, NewCheckpoint(f.log, nil, t0))); err != nil {
		t.Errorf("the new root's checkpoint: %v", err)
	}
}

// TestCheckpointNamesAHeldHead: a checkpoint is taken only when the log
// holds the head it names, at its n, valid and on its chosen chain
// (MemberLog.tla CpTakes, CpValid); another organisation's is refused.
func TestCheckpointNamesAHeldHead(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	c := NewCheckpoint(f.log, nil, t0)
	if c.Head != h || c.N != n || c.Issuers != "0" || c.Life != int64(MaxCheckpointLife/time.Second) {
		t.Fatalf("NewCheckpoint = %+v", c)
	}
	behind := genesisOnly(t)
	if err := cpCheck(behind.log, cpLine(t, kRoot, c)); !errors.Is(err, ErrCheckpoint) || !strings.Contains(err.Error(), "does not hold") {
		t.Errorf("a head the log lacks: %v", err)
	}
	forged := f.sign(kIss, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "x-1", Person: "ana@example.com"})
	_ = f.log.Merge(forged) // held, never valid (the issuer signs no entry)
	fc := c
	fc.Head, fc.N = id(t, forged), n+1
	if err := cpCheck(f.log, cpLine(t, kRoot, fc)); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("a head held but not valid: %v", err)
	}
	wrongN := c
	wrongN.N++
	if err := cpCheck(f.log, cpLine(t, kRoot, wrongN)); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("a head at another n: %v", err)
	}
	other := c
	other.Org = strings.Repeat("a", 64)
	if err := cpCheck(f.log, cpLine(t, kRoot, other)); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("another organisation's: %v", err)
	}
	// a fork: the admin's add on an older head loses to the root's; a
	// checkpoint naming it names a valid entry off the chosen chain.
	pa, pn := f.log.Head()
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kBob)})
	side := f.on(pa, pn, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "new-1", Person: "ana@example.com"})
	if err := f.log.Merge(side); err != nil {
		t.Fatal(err)
	}
	if hd, _ := f.log.Head(); hd == id(t, side) {
		t.Fatal("the admin's fork won over the root's removal")
	}
	sc := c
	sc.Head, sc.N = id(t, side), pn+1
	if err := cpCheck(f.log, cpLine(t, kRoot, sc)); !errors.Is(err, ErrCheckpoint) || !strings.Contains(err.Error(), "chosen chain") {
		t.Errorf("a checkpoint naming a valid entry off the chain: %v", err)
	}
}

// TestCheckpointHeadOnChain: a checkpoint holds only while the head it
// names is on the log's chosen chain (MemberLog.tla CheckpointOnChain,
// mutant cp-off-chain). Two admins sign on one head; the log takes the
// higher id first, the root signs on it and checkpoints that head. When
// the lower sibling arrives the chosen chain moves to it, the root's
// entries leave the chain, and the checkpoint no longer checks.
func TestCheckpointHeadOnChain(t *testing.T) {
	f := newOrg(t)
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "ad2@example.com"})
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin2), Person: "ad2@example.com", Machine: "ad-2"})
	first := f.sign(kAdmin, OpPersonAdd, PersonAdd{Email: "x@example.com"})
	late := f.sign(kAdmin2, OpPersonAdd, PersonAdd{Email: "y@example.com"})
	if id(t, first) < id(t, late) {
		first, late = late, first
	}
	if err := f.log.Append(first, t0); err != nil {
		t.Fatal(err)
	}
	f.must(kRoot, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: []string{"db"}})
	cp := cpLine(t, kRoot, NewCheckpoint(f.log, nil, t0))
	if err := cpCheck(f.log, cp); err != nil {
		t.Fatal(err)
	}
	// a later head on the same chain: the checkpoint's head stays on it.
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "z@example.com"})
	if err := cpCheck(f.log, cp); err != nil {
		t.Fatalf("a checkpoint of an earlier head of the chain: %v", err)
	}
	if err := f.log.Merge(late); err != nil {
		t.Fatal(err)
	}
	if h, _ := f.log.Head(); h != id(t, late) {
		t.Fatal("setup: the lower sibling did not become the head")
	}
	if err := cpCheck(f.log, cp); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("a checkpoint whose head left the chosen chain (the move it covered no longer applies: ana's groups %v): %v, want ErrCheckpoint",
			f.log.State().Machines[kid(t, kAna)].Groups, err)
	}
}

// TestCheckpointCanonical: one checkpoint has one byte form; its life is
// at most MaxCheckpointLife; its at is UTC to the second; its signature is
// over CheckpointPrefix, never a log entry's.
func TestCheckpointCanonical(t *testing.T) {
	f := newOrg(t)
	c := NewCheckpoint(f.log, big.NewInt(3), t0)
	line := cpLine(t, kRoot, c)
	p, err := ParseCheckpoint(line)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Line(), line) || !p.Time().Equal(t0) || !p.Until().Equal(t0.Add(MaxCheckpointLife)) || p.IssuersNumber().Int64() != 3 {
		t.Fatalf("parsed %+v", p)
	}
	for name, mut := range map[string]func(*Checkpoint){
		"life too long": func(c *Checkpoint) { c.Life++ },
		"life zero":     func(c *Checkpoint) { c.Life = 0 },
		"local time":    func(c *Checkpoint) { c.At = "2026-11-30T10:00:00+01:00" },
		"issuers -1":    func(c *Checkpoint) { c.Issuers = "-1" },
		"issuers 03":    func(c *Checkpoint) { c.Issuers = "03" },
	} {
		m := c
		mut(&m)
		if _, err := ParseCheckpoint(cpLine(t, kRoot, m)); !errors.Is(err, ErrCheckpoint) {
			t.Errorf("%s: %v, want ErrCheckpoint", name, err)
		}
	}
	spaced := bytes.Replace(line, []byte(`,"n"`), []byte(`, "n"`), 1)
	if _, err := ParseCheckpoint(spaced); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("re-encoded: %v", err)
	}
	tampered := bytes.Replace(line, []byte(`"issuers":"3"`), []byte(`"issuers":"0"`), 1)
	if err := cpCheck(f.log, tampered); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("issuers changed after signing: %v", err)
	}
	// an entry's signature over the same fields is no checkpoint's
	if _, err := Parse(line); err == nil {
		t.Error("a checkpoint parsed as a log entry")
	}
}
