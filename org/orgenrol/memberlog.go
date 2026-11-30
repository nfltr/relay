// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The member log over the relay (lane RH3; nfltr
// docs/decisions/root-held-membership-2026-11-28.md section 3): the
// issuer publishes its chain in orgpki.MemberLogMailbox and appends a
// signer's entry only on its head (orgpki.Issuer.AppendLog); a signer
// whose copy is behind is answered with the newer entries, takes them
// and signs again (People.tla Stale, MemberLog.tla StaleSign).

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/relay/client/orglog"
	"github.com/nfltr/relay/org/orgmachine"
	"github.com/nfltr/relay/org/orgpki"
)

// moved reports whether merging a stale answer's newer entries moved l's
// head on from (prev, n). The catch-ups of one append are bounded by that
// progress, not a count: each stale answer carries the entries other
// signers appended first, so among N signers at once each signs at most N
// times, and an answer that moves nothing ends the append (lane ADMINANY:
// 20 machines redeeming at once outran a bound of 5).
func moved(l *orglog.Log, prev string, n uint64) bool {
	p, m := l.Head()
	return p != prev || m != n
}

// ReadLog is the member log's chain the issuer last published, pinned to
// root (its genesis names root, or the chain rotated to it): the relay can
// withhold it, not forge it. nil and no error when none is published.
func ReadLog(ctx context.Context, mb Mailbox, orgID string, root crypto.PublicKey, wait time.Duration) (*orglog.Log, error) {
	l, _, err := ReadLogCheckpoint(ctx, mb, orgID, root, wait)
	return l, err
}

// ReadLogCheckpoint is ReadLog and the checkpoint the issuer carries with
// it (lane CHECKPOINT; nil: none), for orgid.Verifier.TakeCheckpoint.
func ReadLogCheckpoint(ctx context.Context, mb Mailbox, orgID string, root crypto.PublicKey, wait time.Duration) (*orglog.Log, []byte, error) {
	data, err := latest(ctx, mb, orgpki.MemberLogMailbox(orgID), wait)
	if err != nil || data == nil {
		return nil, nil, err
	}
	var m orgpki.LogMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, fmt.Errorf("the member log message: %w", err)
	}
	l, err := orgpki.PinMemberLog(root, m.Lines)
	return l, m.Checkpoint, err
}

// SendLog posts one entry for the issuer to append and waits for its
// answer (orgpki.LogAnswer); a refusal is an error (orglog.ErrStale when
// the entry was signed on another head: the answer carries the newer
// entries).
func SendLog(ctx context.Context, mb Mailbox, orgID string, line []byte, wait time.Duration) (orgpki.LogAnswer, error) {
	a, err := exchange(ctx, mb, orgID, orgpki.Request{ID: randomID(), Log: &orgpki.LogAppend{Line: line}}, wait)
	var la orgpki.LogAnswer
	if a.Log != nil {
		la = *a.Log
	}
	if err != nil && a.Refused == "" {
		return la, err
	}
	if a.Refused != "" {
		if !la.Appended && len(la.Newer) > 0 {
			return la, fmt.Errorf("%w: %s", orglog.ErrStale, a.Refused)
		}
		return la, fmt.Errorf("%w: %s", orgpki.ErrRefused, a.Refused)
	}
	return la, nil
}

// SendCheckpoint posts a checkpoint the root or an admin signed
// (orglog.SignCheckpoint) for the issuer to carry (lane CHECKPOINT): in
// the member log's mailbox and in every enrolment's answer. A refusal is
// an error; an older one than the issuer's is taken as sent.
func SendCheckpoint(ctx context.Context, mb Mailbox, orgID string, line []byte, wait time.Duration) error {
	a, err := exchange(ctx, mb, orgID, orgpki.Request{ID: randomID(), Checkpoint: &orgpki.CheckpointPost{Line: line}}, wait)
	if err != nil && a.Refused == "" {
		return err
	}
	if a.Refused != "" {
		return fmt.Errorf("%w: %s", orgpki.ErrRefused, a.Refused)
	}
	return nil
}

// Append signs an entry on the head of l (sign: the signer's entry on
// prev at n) and has the issuer append it; a stale answer's newer
// entries are merged into l and the entry signed again on the new head
// ("the log moved, approve again": sign may prompt). l is the caller's
// pinned copy (ReadLog), brought up to the issuer's head.
func Append(ctx context.Context, mb Mailbox, orgID string, l *orglog.Log, sign func(prev string, n uint64) ([]byte, error), wait time.Duration) error {
	for {
		prev, n := l.Head()
		line, err := sign(prev, n)
		if err != nil {
			return err
		}
		a, err := SendLog(ctx, mb, orgID, line, wait)
		if errors.Is(err, orglog.ErrStale) {
			if err := l.Merge(a.Newer...); err != nil {
				return fmt.Errorf("the issuer's newer entries: %w", err)
			}
			if moved(l, prev, n) {
				continue
			}
		}
		if err != nil {
			return err
		}
		return l.Merge(line)
	}
}

// JoinByCode enrols this machine into dir as name by an add code: the
// code's one-shot key signs a redeem entry of the machine's new key on
// the head of the log the issuer published (pinned to the organisation's
// root, checked against pins), the issuer appends it and certifies that
// key (orgpki.Issuer.EnrolByLog); a stale head is caught up and signed
// again. The machine keeps the log the answer carries (LogFile): what
// admits it, and opens the A2A machine key the answer seals, if any. Run again, it asks again with the same key (JoinKeyFile).
func JoinByCode(ctx context.Context, mb Mailbox, dir string, pins Pins, orgID string, code ed25519.PrivateKey, name string, wait time.Duration, now func() time.Time) (Joined, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	ver, root, rm, cm, err := trust(ctx, mb, orgID, pins, time.Time{}, wait, now)
	if err != nil {
		return Joined{}, err
	}
	l, err := ReadLog(ctx, mb, orgID, root.PublicKey, min(pollWait, wait))
	if err != nil {
		return Joined{}, err
	}
	if l == nil {
		return Joined{}, errors.New("the issuer has published no member log: the code cannot be redeemed (the relay withholds it, or the issuer is not serving)")
	}
	codeID, err := orglog.KeyID(code.Public())
	if err != nil {
		return Joined{}, err
	}
	reqID := randomID()
	key, _, err := pendingKey(dir, JoinKeyFile, "Code", codeID, reqID)
	if err != nil {
		return Joined{}, err
	}
	csr, err := csrOf(key)
	if err != nil {
		return Joined{}, err
	}
	mk, err := orglog.EncodeKey(key.Public())
	if err != nil {
		return Joined{}, err
	}
	org := orgpki.LogID(l)
	var a orgpki.Answer
	var entry []byte // the redeem the issuer answered: what its sealed key is signed with
	for {
		prev, n := l.Head()
		e, err := orgpki.SignLogEntry(code, org, prev, n, orglog.OpRedeem, orglog.Redeem{Key: mk, Machine: name}, now())
		if err != nil {
			return Joined{}, err
		}
		entry = e
		a, err = exchange(ctx, mb, orgID, orgpki.Request{ID: randomID(), Enrol: &orgpki.EnrolRequest{CSR: csr, Entry: entry, MachineID: pins.MachineID}}, min(AnswerWait, wait))
		if a.Refused != "" && a.Log != nil && !a.Log.Appended && len(a.Log.Newer) > 0 {
			if err := l.Merge(a.Log.Newer...); err != nil {
				return Joined{}, fmt.Errorf("the issuer's newer entries: %w", err)
			}
			if !moved(l, prev, n) { // stale with nothing newer: the key stays for a retry
				return Joined{}, fmt.Errorf("%w: %s; try again", orglog.ErrStale, a.Refused)
			}
			continue
		}
		if a.Refused != "" {
			_ = os.Remove(filepath.Join(dir, JoinKeyFile)) // refused: the code answers this key no more
			return Joined{}, fmt.Errorf("%w: %s", orgpki.ErrRefused, a.Refused)
		}
		if err != nil {
			return Joined{}, err
		}
		break
	}
	if _, err := ver.TakeLog(a.MemberLog); err != nil { // what the machine will hold: it must admit the key
		return Joined{}, fmt.Errorf("the answer's member log: %w", err)
	}
	if err := orgmachine.Checked(ver, a.Cert, a.Issuer, a.HostCert, key, name, now()); err != nil {
		return Joined{}, fmt.Errorf("the answer: %w", err)
	}
	if err := orgmachine.WriteFiles(dir, orgmachine.Enrolment{Root: rm.Root, Recovery: rm.Recovery, Cert: a.Cert, Issuer: a.Issuer, HostCert: a.HostCert, CRL: cm.CRL, Issuers: rm.Issuers, Key: key, Log: a.MemberLog, Checkpoint: a.Checkpoint}); err != nil {
		return Joined{}, err
	}
	_ = os.Remove(filepath.Join(dir, JoinKeyFile)) // installed: the machine's key now
	var jd Joined
	if jd.Cert, err = x509.ParseCertificate(a.Cert); err != nil || a.MachineKey == nil {
		return jd, err
	}
	if jd.MachineKey, err = orgpki.OpenMachineKey(*a.MachineKey, orgpki.EntryKeyID(entry), a.Cert, a.Issuer, root, key, now()); err != nil {
		return jd, fmt.Errorf("enrolled, but the A2A machine key: %w", err)
	}
	jd.KeyID = a.MachineKey.KeyID
	return jd, nil
}

// followLog takes every chain the issuer publishes into m (catch-up: a
// removal or a move the machine's sessions must see; orgmachine
// TakeGossip keeps only what the machine's pinned log takes).
func followLog(ctx context.Context, mb Mailbox, m *orgmachine.Machine, every time.Duration, logger *slog.Logger) {
	follow(ctx, mb, orgpki.MemberLogMailbox(m.OrgID()), every, func(p []byte) error {
		var msg orgpki.LogMessage
		if err := json.Unmarshal(p, &msg); err != nil {
			return err
		}
		_, err := m.TakeGossip(msg.Lines, nil, msg.Checkpoint)
		return err
	}, m.Changed, logger)
}

// joinEntry is the device's join entry of key as name, signed by the
// invite's one-shot key on l's head.
func joinEntry(l *orglog.Log, invite string, key ed25519.PrivateKey, name string, now time.Time) ([]byte, error) {
	if name == "" {
		return nil, errors.New("a join under a member log names the machine (Pins.Name)")
	}
	ik, err := orgpki.InviteKey(invite)
	if err != nil {
		return nil, err
	}
	mk, err := orglog.EncodeKey(key.Public())
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(name, "-") {
		name = freeName(l.State(), name)
	}
	prev, n := l.Head()
	return orgpki.SignLogEntry(ik, orgpki.LogID(l), prev, n, orglog.OpJoin, orglog.Join{Key: mk, Machine: name}, now)
}

// freeName is the first prefix<n>, n from 1, no live machine of st holds.
func freeName(st *orglog.State, prefix string) string {
	taken := map[string]bool{}
	for _, m := range st.Machines {
		taken[m.Machine] = true
	}
	for n := 1; ; n++ {
		if name := prefix + strconv.Itoa(n); !taken[name] {
			return name
		}
	}
}
