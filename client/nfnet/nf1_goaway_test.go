// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/relay/client/nf1"
	relayv1 "github.com/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/relay/proto/wire/dataplane"
)

// drainingNF1Relay is a relay process draining for a restart: it answers
// one data connection's upgrade, then drains it at once (GOAWAY; it closes
// once the client read it). drained is closed when it did.
func drainingNF1Relay(t *testing.T) (dial func(context.Context, string) (net.Conn, error), drained <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	go func() {
		defer close(done)
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close() //nolint:errcheck
		if _, err := http.ReadRequest(bufio.NewReader(nc)); err != nil {
			return
		}
		mux, err := dataplane.Accept(context.Background(), nc, dataWindow, "allow")
		if err != nil {
			return
		}
		go func() { _ = mux.Serve(nil) }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mux.Drain(ctx)
		close(d)
	}()
	return func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}, d
}

// restartingRelay dials old for the first data connection, new for the
// rest, and counts the dials.
func restartingRelay(old, new func(context.Context, string) (net.Conn, error), n *atomic.Int32) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, relay string) (net.Conn, error) {
		if n.Add(1) == 1 {
			return old(ctx, relay)
		}
		return new(ctx, relay)
	}
}

// TestNF1DialSurvivesRelayRestart: an nf1 dial whose data connection the
// relay drains (its open fails link.ErrGoAway) opens once more on a new
// one to the same address and reaches the new process; one still draining
// at the redial is the dial's error (one redial, no loop).
func TestNF1DialSurvivesRelayRestart(t *testing.T) {
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	old, drained := drainingNF1Relay(t)
	cfg, srvc, _ := nf1Relay(t, l)
	var n atomic.Int32
	first := true
	d := dialer(t, cfg)
	d.nf1Serving = func(*dataplane.Mux) {
		if first { // the open comes after the client read the GOAWAY
			first = false
			<-drained
		}
	}
	d.cfg.DialRelay = restartingRelay(old, cfg.DialRelay, &n)
	c, err := dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if err != nil {
		t.Fatalf("dial across the relay's restart: %v", err)
	}
	defer c.Close() //nolint:errcheck
	srv := <-srvc
	defer srv.Close() //nolint:errcheck
	echoAndHalfCloseWith(t, c, srv)
	if got := n.Load(); got != 2 {
		t.Fatalf("%d data connections; want 2 (the drained one, then the new process's)", got)
	}

	old1, drained1 := drainingNF1Relay(t)
	old2, drained2 := drainingNF1Relay(t)
	n.Store(0)
	waits := []<-chan struct{}{drained1, drained2}
	d2 := dialer(t, cfg)
	d2.nf1Serving = func(*dataplane.Mux) { <-waits[0]; waits = waits[1:] }
	d2.cfg.DialRelay = restartingRelay(old1, old2, &n)
	_, err = dial(t, d2, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if !errors.Is(err, link.ErrGoAway) {
		t.Fatalf("dial with the relay still draining: %v; want link.ErrGoAway", err)
	}
	if got := n.Load(); got != 2 {
		t.Fatalf("%d data connections; want 2 (one redial)", got)
	}
}

// TestNF1DialDoesNotRedialOtherErrors: an open that fails for another
// reason than the relay's GOAWAY is the dial's error, with no second dial.
func TestNF1DialDoesNotRedialOtherErrors(t *testing.T) {
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, _ := nf1Relay(t, l)
	var n atomic.Int32
	d := dialer(t, cfg)
	d.nf1Serving = func(m *dataplane.Mux) { _ = m.Close() } // the open fails net.ErrClosed
	d.cfg.DialRelay = restartingRelay(cfg.DialRelay, cfg.DialRelay, &n)
	_, err = dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if err == nil || errors.Is(err, link.ErrGoAway) {
		t.Fatalf("dial: %v; want the open's error, no GOAWAY", err)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("%d data connections; want 1 (no redial)", got)
	}
}

// TestNF1DialAsksAgainOnDrainingRefusal: an nf1 open the old process
// refuses as draining (its agent already moved to the new process) is
// asked again on a new data connection and reaches the new process, with
// or without direct paths; "not served" is never asked again.
func TestNF1DialAsksAgainOnDrainingRefusal(t *testing.T) {
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	for _, direct := range []DirectMode{DirectOff, DirectOn} {
		cfg, srvc, _ := nf1Relay(t, l)
		var n atomic.Int32
		d := dialer(t, cfg)
		d.cfg.DialRelay = restartingRelay(refusingNF1Relay(t, relayv1.ErrorReason_ERROR_REASON_RELAY_DRAINING, "the relay is draining").DialRelay, cfg.DialRelay, &n)
		c, err := dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: direct})
		if err != nil {
			t.Fatalf("direct %v: dial across the relay's restart: %v", direct, err)
		}
		srv := <-srvc
		echoAndHalfCloseWith(t, c, srv)
		_ = c.Close()
		_ = srv.Close()
		if got := n.Load(); got != 2 {
			t.Fatalf("direct %v: %d data connections; want 2 (the draining one, then the new process's)", direct, got)
		}
	}

	cfg, _, _ := nf1Relay(t, l)
	var n atomic.Int32
	d := dialer(t, cfg)
	d.cfg.DialRelay = restartingRelay(refusingNF1Relay(t, relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE, "no nf1 service at this address").DialRelay, cfg.DialRelay, &n)
	_, err = dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if !errors.Is(err, nf1.ErrNotServed) && CodeOf(err) != CodeNotFound {
		t.Fatalf("dial of an address not served: %v; want not found", err)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("%d data connections; want 1 (not asked again)", got)
	}
}
