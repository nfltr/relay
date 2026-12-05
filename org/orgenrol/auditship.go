// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The keeper's half of the session audit: the lines of the
// machine's audit log the issuer has not acknowledged go to it sealed
// (orgpki.SealAudit) on the enrol drop box with the machine's signed
// head, in one post of what is pending, at most one post every
// orgaudit.ShipEvery (a backlog over shipMax apart), the head alone
// every orgaudit.BeatEvery. One process of the machine ships at a time
// (shipLock); where it stands is shipFile. Each round first closes the
// sessions of the machine's processes that ended without closing them
// (orgmachine CloseLost), and an answered post rotates the log
// (orgaudit.Rotate, auditRotateAt): spec/AuditLog.tla.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/relay/client/orgaudit"
	"github.com/nfltr/relay/org/internal/orgfiles"
	"github.com/nfltr/relay/org/orgmachine"
	"github.com/nfltr/relay/org/orgpki"
)

const (
	shipLock = "sessions.ship.lock"
	shipFile = "sessions.sent" // shipped: the log and the bytes of it the issuer acknowledged
	shipMax  = 256 << 10       // bytes of lines in one post
	// auditRotateAt: the machine's log is rotated past what the issuer
	// acknowledged once it is over this (about 2000 sessions).
	auditRotateAt = 1 << 20
)

type shipped struct {
	Log    string `json:"log"`
	Offset int64  `json:"offset"`
}

// shipAudit ships m's audit lines until ctx ends: a line written while
// nothing was posted for every ships at once, the lines written within
// every of a post (or of a failed one) go together in the next, so a
// machine posts at most once every every however many sessions it serves
// (a post a line, 10 a minute from one machine, filled the issuer's
// answers mailbox: TestAuditShipsABurstInOnePost).
func shipAudit(ctx context.Context, mb Mailbox, m *orgmachine.Machine, wait, every time.Duration, now func() time.Time, logger *slog.Logger) {
	var beat time.Time // the last post the issuer answered
	for ctx.Err() == nil {
		if _, err := m.CloseLost(now()); err != nil {
			logger.Warn("org: a gone process's open sessions were not closed (again next round)", "error", err)
		}
		wake := m.Audited() // this process wrote a line: ship it now
		switch posted, more, err := shipOnce(ctx, mb, m, now().Sub(beat) >= orgaudit.BeatEvery, wait, now); {
		case errors.Is(err, orgfiles.ErrLocked): // another process of the machine ships
		case err != nil:
			if ctx.Err() == nil {
				logger.Warn("org: the session audit did not reach the issuer (again shortly; the machine keeps every line)", "error", err)
			}
			wake = nil // a failed post: again after every, not at the next line
		case posted:
			beat = now()
			if more { // a backlog over shipMax: the next post now (TestKeeperShipsABacklogAndRotates)
				continue
			}
			wake = nil // the lines within every of this post go in the next one
		}
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
		case <-wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// shipOnce posts what is unacknowledged (or, with beat, the head alone)
// and takes the issuer's answer. posted: a post was answered; more: it
// carried shipMax bytes, so lines may wait behind them.
func shipOnce(ctx context.Context, mb Mailbox, m *orgmachine.Machine, beat bool, wait time.Duration, now func() time.Time) (posted, more bool, err error) {
	dir := m.Dir()
	unlock, err := orgfiles.TryLock(filepath.Join(dir, shipLock))
	if err != nil {
		return false, false, err
	}
	defer unlock()
	var at shipped
	if err := readJSON(filepath.Join(dir, shipFile), &at); err != nil {
		return false, false, err
	}
	lines, end, full, err := unshipped(dir, &at)
	if err != nil || len(lines) == 0 && !beat {
		return false, false, err
	}
	last, err := orgaudit.Last(dir)
	if err != nil || last == nil {
		return false, false, err
	}
	if len(lines) > 0 {
		last = lines[len(lines)-1]
	}
	lr, err := orgaudit.Parse(last)
	if err != nil {
		return false, false, err
	}
	cert, key := m.Current()
	head, err := orgaudit.SignHead(orgaudit.Signing{Log: lr.Log, Seq: lr.Seq, Prev: orgaudit.Hash(last), Machine: lr.Machine, Cert: cert, Key: key, At: now()})
	if err != nil {
		return false, false, err
	}
	iss := m.Issuer()
	if iss == nil { // a hosted renewal's chain, after a restart: the issuer's next renewal brings it
		return false, false, errors.New("org: no issuer certificate to seal the audit lines to (a hosted renewal); they ship after the issuer's next renewal")
	}
	sealed, err := orgpki.SealAudit(iss, orgpki.AuditBatch{Lines: lines, Head: head})
	if err != nil {
		return false, false, err
	}
	// A batch's id is its lines (a retry is answered as the first post);
	// a beat's its time.
	id := fmt.Sprintf("audit-%s-%d-%d", lr.Log, at.Offset, end)
	if len(lines) == 0 {
		id = fmt.Sprintf("audit-%s-beat-%d", lr.Log, now().UnixNano())
	}
	a, err := exchange(ctx, mb, m.OrgID(), orgpki.Request{ID: id, Audit: &orgpki.AuditRequest{Sealed: sealed}}, wait)
	if err != nil {
		return false, false, err
	}
	if a.Audit == nil {
		return false, false, errors.New("the issuer's answer names no audit position")
	}
	// The issuer took what verified and logged the rest: either way
	// these lines are done (the machine's own copy keeps them).
	at.Log, at.Offset = lr.Log, end
	if err := writeJSON(filepath.Join(dir, shipFile), at); err != nil {
		return true, false, err
	}
	_, err = orgaudit.Rotate(dir, at.Offset, auditRotateAt, func(cut int64) error {
		at.Offset -= cut
		return writeJSON(filepath.Join(dir, shipFile), at)
	})
	return true, full, err
}

// unshipped are the complete lines of dir's audit log after at (at most
// shipMax bytes), where they end and whether shipMax bytes were read
// (full). A log whose first line is not of at's log (the file replaced) is
// shipped from its start.
func unshipped(dir string, at *shipped) ([][]byte, int64, bool, error) {
	f, err := os.Open(filepath.Join(dir, orgaudit.LogFile)) // #nosec G304 -- the machine's own directory
	if os.IsNotExist(err) {
		return nil, at.Offset, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()
	first := make([]byte, 2048)
	n, err := f.ReadAt(first, 0)
	if err != nil && err != io.EOF {
		return nil, 0, false, err
	}
	if r, err := orgaudit.Parse(first[:max(bytes.IndexByte(first[:n], '\n'), 0)]); err != nil || r.Log != at.Log {
		at.Offset = 0
	}
	buf := make([]byte, shipMax)
	n, err = f.ReadAt(buf, at.Offset)
	full := n == len(buf)
	if err != nil && err != io.EOF {
		return nil, 0, false, err
	}
	buf = buf[:bytes.LastIndexByte(buf[:n], '\n')+1]
	var lines [][]byte
	for l := range bytes.Lines(buf) {
		lines = append(lines, bytes.TrimSuffix(l, []byte("\n")))
	}
	return lines, at.Offset + int64(len(buf)), full, nil
}
