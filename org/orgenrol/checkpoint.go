// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The member log's checkpoint at an admin machine (lane CHECKPOINT; nfltr
// docs/decisions/root-held-membership-2026-11-28.md section 14;
// spec/rootheld/MemberLog.tla Renew): the keeper of a machine whose key
// is an admin in its log signs a new checkpoint once the one it holds is
// orglog.CheckpointRenew (3 days) old, and has the issuer carry it; every
// keeper warns once the checkpoint it holds is orglog.CheckpointWarn (5
// days) old, two days before its machine admits no one.

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
	"github.com/nfltr/relay/org/orgmachine"
)

// CheckpointEvery is how often a keeper looks at its checkpoint's age.
const CheckpointEvery = time.Hour

// RenewCheckpoint signs and sends a checkpoint when m's key is an admin's
// (or the root's) in its log and the checkpoint m holds is at least
// orglog.CheckpointRenew old or there is none; m takes it at once. renewed
// is whether it signed one; a machine that is no admin signs none and
// errs nothing.
func RenewCheckpoint(ctx context.Context, mb Mailbox, m *orgmachine.Machine, now time.Time, wait time.Duration) (renewed bool, err error) {
	if at, _, ok := m.Verifier().CheckpointTime(); ok && now.Sub(at) < orglog.CheckpointRenew {
		return false, nil
	}
	_, key := m.Current()
	if key == nil {
		return false, nil
	}
	line, err := m.Verifier().SignCheckpoint(key, now)
	if errors.Is(err, orgid.ErrNotAdmin) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := SendCheckpoint(ctx, mb, m.OrgID(), line, wait); err != nil {
		return false, err
	}
	_, err = m.TakeGossip(nil, nil, line)
	return true, err
}

// CheckpointWarning is the warning for a checkpoint signed at at, lapsing
// at until, at now: "" until it is orglog.CheckpointWarn old.
func CheckpointWarning(at, until, now time.Time) string {
	if now.Sub(at) < orglog.CheckpointWarn {
		return ""
	}
	return "no admin machine has renewed the member log's checkpoint since " + at.UTC().Format(time.RFC3339) +
		": every machine holding it admits no one from " + until.UTC().Format(time.RFC3339) + " (start an admin machine's nfltr daemon)"
}

// PreLogWarning is the warning of a machine of an organisation from before
// the member log that holds none (its issuer certificate names none:
// orgid.NamesMemberLog): it admits by the issuer's certificates, as before
// the log, until the log reaches it (lane LOGMIGRATE). "" otherwise.
func PreLogWarning(m *orgmachine.Machine) string {
	if m.HoldsLog() || m.Issuer() == nil || orgid.NamesMemberLog(m.Issuer()) {
		return ""
	}
	return "this organisation was made before nfltr's member log: its machines admit by the issuer's certificates, as before, until its owner runs " +
		orgid.UpgradeCommand + " on the root's machine"
}

// keepCheckpoint is the keeper's checkpoint round, every CheckpointEvery:
// the renewal at an admin machine, the warning at every machine.
func keepCheckpoint(ctx context.Context, mb Mailbox, m *orgmachine.Machine, now func() time.Time, wait time.Duration, logger *slog.Logger) {
	for ctx.Err() == nil {
		t := now()
		if renewed, err := RenewCheckpoint(ctx, mb, m, t, wait); err != nil {
			logger.Warn("org: the member log's checkpoint was not renewed", "error", err)
		} else if renewed {
			logger.Info("org: renewed the member log's checkpoint")
		}
		if w := PreLogWarning(m); w != "" {
			logger.Warn("org: " + w)
		} else if at, until, ok := m.Verifier().CheckpointTime(); !ok {
			logger.Warn("org: this machine holds no valid checkpoint of its member log: it admits no one")
		} else if w := CheckpointWarning(at, until, t); w != "" {
			logger.Warn("org: " + w)
		}
		select {
		case <-ctx.Done():
		case <-time.After(CheckpointEvery):
		}
	}
}
