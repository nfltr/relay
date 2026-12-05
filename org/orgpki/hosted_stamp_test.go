// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The hosted signer's stamp over the issuer's CRL (the relay server's
// spec/HostedIssuer/HostedRemove.tla): a member admits a
// hosted certificate only under a stamp at most a day old, signed by the
// live delegation's key, over a CRL it holds whose number is not lower
// than the highest it has seen. One test per mutant (testdata/mutants.txt).

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orghosted"
	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// stale-stamp: a stamp StampLife old admits no one; a fresh one again.
func TestHostedStampStaleRefused(t *testing.T) {
	h := newHostedOrg(t)
	at := t0.Add(2 * time.Hour)
	h.stamp(t, t0, at)
	now := at.Add(orghosted.StampLife)
	c := h.renew(t, h.delegate, h.a, now.Add(-time.Minute), t0.Add(orghosted.DelegationLife))
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err == nil || !strings.Contains(err.Error(), "over 24h0m0s old") {
		t.Fatalf("admitted under a stamp a day old: %v", err)
	}
	if err := h.ver.TakeStamp(h.stampOf(t, h.delegate, t0, at), now); err == nil {
		t.Fatal("a stamp a day old taken")
	}
	h.stamp(t, t0, now)
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err != nil {
		t.Fatalf("refused under a fresh stamp: %v", err)
	}
}

// lower-number: a stamp over an older CRL than one the member saw is
// refused (a replay), and once a checkpoint names a newer CRL number the
// stamp held admits no one until one over it comes (rollback detected).
func TestHostedStampLowerNumberRefused(t *testing.T) {
	h := newHostedOrg(t)
	at := t0.Add(time.Hour)
	older := h.stampOf(t, h.delegate, at, at.Add(time.Minute)) // CRL n
	h.stamp(t, at, at.Add(2*time.Minute))                      // CRL n+1
	if err := h.ver.TakeStamp(older, at.Add(3*time.Minute)); err == nil || !strings.Contains(err.Error(), "a rollback") {
		t.Fatalf("a stamp over an older CRL taken: %v", err)
	}
	now := at.Add(time.Hour)
	c := h.renew(t, h.delegate, h.a, now.Add(-time.Minute), t0.Add(orghosted.DelegationLife))
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err != nil {
		t.Fatalf("refused under the newest stamp: %v", err)
	}
	cp := orglog.NewCheckpoint(h.vlog.log, nil, time.Now().Truncate(time.Second))
	cp.CRL = strconv.Itoa(99) // an admin holds CRL 99, the relay withholds it
	line, err := orglog.SignCheckpoint(h.root, cp)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.ver.TakeCheckpoint(line, time.Now()); !ok || err != nil {
		t.Fatalf("checkpoint not taken: %v %v", ok, err)
	}
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err == nil || !strings.Contains(err.Error(), "older than the newest this machine has seen (99)") {
		t.Fatalf("admitted under a stamp older than the checkpoint's CRL: %v", err)
	}
}

// A stamp over another CRL than the one beside it, or by another key, is
// refused.
func TestHostedStampMustCoverItsCRL(t *testing.T) {
	h := newHostedOrg(t)
	at := t0.Add(time.Hour)
	a := h.stampOf(t, h.delegate, at, at)
	b := h.stampOf(t, h.delegate, at, at)
	a.CRL = b.CRL
	if err := h.ver.TakeStamp(a, at); err == nil || !strings.Contains(err.Error(), "not over this CRL") {
		t.Fatalf("a stamp over another CRL taken: %v", err)
	}
	if err := h.ver.TakeStamp(h.stampOf(t, newKey(t), at, at), at); err == nil || !strings.Contains(err.Error(), "not signed by the delegate key") {
		t.Fatalf("a stamp by another key taken: %v", err)
	}
}
