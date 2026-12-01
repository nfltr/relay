// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
	"github.com/nfltr/relay/org/orgissuer"
	"github.com/nfltr/relay/org/orgmachine"
	"github.com/nfltr/relay/org/orgpki"
)

// TestUpgradeAdmitsAPreLogFleetWithNoMemberCommand (lane RH6): machines an
// issuer with no member log enrolled by tokens (an organisation made before
// lane RH3) refuse each other, naming the fix; once the root's RosterLog
// and a checkpoint are appended on the issuer's machine, the serving
// issuer publishes the log, every member's keeper takes it on its next
// check and they admit each other again; nothing runs on a member.
//
// Lane LOGMIGRATE: that refusal is only for an issuer certificate that
// names a member log (an organisation made with one, its log withheld).
// A real organisation from before the log (v2.1.96: its root-signed
// issuer certificate names none) keeps admitting by its issuer's
// certificates while its machines hold no log, each machine warning
// that its owner should upgrade, and admits by the log once it arrives.
func TestUpgradeAdmitsAPreLogFleetWithNoMemberCommand(t *testing.T) {
	t.Run("marked", func(t *testing.T) { upgradeFleet(t, false) })
	t.Run("v2.1.96", func(t *testing.T) { upgradeFleet(t, true) })
}

func upgradeFleet(t *testing.T, preLog bool) {
	clk := &clock{t: time.Now().Truncate(time.Second)}
	var opts []orgpki.IssuerOption
	if preLog {
		opts = append(opts, orgpki.WithoutMemberLog())
	}
	mb, o := newRelay(), newOrg(t, clk.Now(), opts...)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Service{Mailbox: mb, Dir: o.dir, Logger: quiet(), Now: clk.Now, Wait: 50 * time.Millisecond}.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	var ms []*orgmachine.Machine
	for _, name := range []string{"web-1", "web-2"} {
		dir := filepath.Join(t.TempDir(), name)
		_, err := Join(ctx, mb, dir, o.pins, o.token(t, name, clk.Now()), hang, clk.Now)
		check(t, err)
		m, err := orgmachine.Open(dir)
		check(t, err)
		keep(t, ctx, Keeper{Mailbox: mb, Machine: m, Logger: quiet(), Now: clk.Now, AnswerWait: hang, RetryWait: 10 * time.Millisecond, FollowEvery: 50 * time.Millisecond})
		ms = append(ms, m)
	}
	admits := func() error {
		c, _ := ms[1].Current()
		_, err := ms[0].CheckServer([]*x509.Certificate{c, ms[1].Issuer()}, "web-2", clk.Now())
		return err
	}
	if preLog {
		eventually(t, "the members take the CRL and admit by the issuer's certificates", func() bool { return admits() == nil })
		if w := PreLogWarning(ms[0]); !strings.Contains(w, orgid.UpgradeCommand) {
			t.Fatalf("a pre-log machine's warning %q names no fix", w)
		}
	} else {
		eventually(t, "the members take the CRL", func() bool { err := admits(); return err != nil && errors.Is(err, orgid.ErrNoMemberLog) })
		if err := admits(); !strings.Contains(err.Error(), orgid.UpgradeCommand) {
			t.Fatalf("refusal %v names no fix", err)
		}
	}

	o.do(t, func(iss *orgpki.Issuer, st *orgissuer.Store) {
		_, rec2, err := ed25519.GenerateKey(rand.Reader)
		check(t, err)
		lines, err := orgpki.RosterLog(o.rootKey, o.id, "test", [2]crypto.PublicKey{iss.Recovery().PublicKey, rec2.Public()}, iss.Roster(clk.Now()), clk.Now())
		check(t, err)
		for _, l := range lines {
			_, err := iss.AppendLog(l, clk.Now())
			check(t, err)
		}
		l, err := orgpki.PinMemberLog(o.rootKey.Public(), iss.MemberLog())
		check(t, err)
		cp, err := orglog.SignCheckpoint(o.rootKey, orglog.NewCheckpoint(l, nil, clk.Now()))
		check(t, err)
		_, err = iss.TakeCheckpoint(cp)
		check(t, err)
		check(t, st.WriteCheckpoint(cp))
	})
	eventually(t, "web-1 admits web-2 by the log", func() bool { return ms[0].HoldsLog() && admits() == nil })
	if w := PreLogWarning(ms[0]); w != "" {
		t.Fatalf("a machine holding the log still warns %q", w)
	}
}
