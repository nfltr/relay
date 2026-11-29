// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// Early candidates (lane FASTDIRECT; nfltr docs/decisions/iroh-lab-2026-11-29.md
// "Lane FASTDIRECT", link spec/DirectPath.tla Early): the client's
// candidates go with its control exchange's first message.

// TestDirectFirstMessageCarriesCandidates: an agent that has read the
// request and written nothing yet already holds the client's candidates,
// its known address check among them (before: they came only after the
// offer).
func TestDirectFirstMessageCarriesCandidates(t *testing.T) {
	r := newDirectRig(t, DirectOn)
	known := netip.MustParseAddrPort("203.0.113.7:4242")
	r.d.known.Store(&known)
	got := make(chan []string, 1)
	r.d.cfg.Relayed = func(context.Context, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close() //nolint:errcheck
			cfg, err := orgServerConfig(r.org, []string{DirectServiceName}, serviceBind{agent: "web", service: DirectServiceName}, &orgAdmission{}, slog.New(slog.DiscardHandler))
			if err != nil {
				got <- nil
				return
			}
			tc := tls.Server(s, cfg)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(tc)
			var req directRequest
			var cands directCandidates
			if readJSONLine(br, &req) != nil || readJSONLine(br, &cands) != nil { // no offer written yet
				got <- nil
				return
			}
			got <- cands.Candidates
			_ = json.NewEncoder(tc).Encode(directOffer{Error: reasonOff})
		}()
		return c, nil
	}
	r.session(t)
	select {
	case cs := <-got:
		if !slices.Contains(cs, known.String()) {
			t.Fatalf("the first message's candidates %v: want the known address check %s among them", cs, known)
		}
	case <-time.After(10 * time.Second):
		t.Fatal(errors.New("no control exchange"))
	}
}

// TestDirectCheckKnowsTheAddressFirst: the client's own relay's address
// check, asked at its start, is known before any exchange; a network
// change forgets it (the old network's address), and asks again.
func TestDirectCheckKnowsTheAddressFirst(t *testing.T) {
	r := newDirectRig(t, DirectOn)
	if r.d.known.Load() != nil {
		t.Fatal("an address known with no own relay")
	}
	r.d.check(r.relay, r.d.cfg.QADTLS)
	if r.d.known.Load() == nil {
		t.Fatal("the own relay's check answered nothing known")
	}
	r.d.netChanged() // no own relay: nothing asked again
	if a := r.d.known.Load(); a != nil {
		t.Fatalf("known %v after a network change: want it forgotten", *a)
	}
}

// TestDirectEarlyWaitsForARunningCheck: the first message of a client
// whose start-up check is still running carries its answer (the check
// runs beside the first session's own handshake).
func TestDirectEarlyWaitsForARunningCheck(t *testing.T) {
	r := newDirectRig(t, DirectOn)
	r.d.startCheck(r.relay, r.d.cfg.QADTLS)
	got := r.d.early()
	k := r.d.known.Load()
	if k == nil || !slices.Contains(got, *k) {
		t.Fatalf("early %v, known %v: want the running check's answer in the first message", got, k)
	}
}
