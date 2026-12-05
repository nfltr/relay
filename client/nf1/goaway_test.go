// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package nf1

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
	relayv1 "github.com/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/relay/proto/pb"
	"github.com/nfltr/relay/proto/wire/dataplane"
)

// drainingRelay is a relay process draining for a restart: it answers one
// data connection's upgrade, then drains it at once (GOAWAY; it closes
// once the client read it). drained is closed when it did.
func drainingRelay(t *testing.T) (dial func(context.Context, string) (net.Conn, error), drained <-chan struct{}) {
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
		mux, err := dataplane.Accept(context.Background(), nc, window, "allow")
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

// restarting dials old for the first data connection, new for the rest,
// and counts the dials.
func restarting(old, new func(context.Context, string) (net.Conn, error), n *atomic.Int32) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, relay string) (net.Conn, error) {
		if n.Add(1) == 1 {
			return old(ctx, relay)
		}
		return new(ctx, relay)
	}
}

// TestNF1DialSurvivesRelayRestart: a dial whose data connection the relay
// drains (its open fails link.ErrGoAway) opens once more on a new one to
// the same address and reaches the new process.
func TestNF1DialSurvivesRelayRestart(t *testing.T) {
	l, _ := mint(t)
	old, drained := drainingRelay(t)
	fresh, srvc, _ := fakeRelay(t, l)
	var n atomic.Int32
	first := true
	serving := func(*dataplane.Mux) {
		if first { // the open comes after the client read the GOAWAY
			first = false
			<-drained
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, l.Address(), Options{DialRelay: restarting(old, fresh, &n), serving: serving})
	if err != nil {
		t.Fatalf("Dial across the relay's restart: %v", err)
	}
	defer c.Close() //nolint:errcheck
	srv := <-srvc
	defer srv.Close() //nolint:errcheck
	if got := n.Load(); got != 2 {
		t.Fatalf("%d data connections; want 2 (the drained one, then the new process's)", got)
	}
}

// TestNF1DialDoesNotRedialOtherErrors: an open that fails for another
// reason than the relay's GOAWAY is Dial's error, with no second dial.
func TestNF1DialDoesNotRedialOtherErrors(t *testing.T) {
	l, _ := mint(t)
	fresh, _, _ := fakeRelay(t, l)
	var n atomic.Int32
	serving := func(m *dataplane.Mux) { _ = m.Close() } // the open fails net.ErrClosed
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Dial(ctx, l.Address(), Options{DialRelay: restarting(fresh, fresh, &n), serving: serving})
	if !errors.Is(err, ErrUnreachable) || errors.Is(err, link.ErrGoAway) {
		t.Fatalf("Dial: %v; want ErrUnreachable, no GOAWAY", err)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("%d data connections; want 1 (no redial)", got)
	}
}

// TestNF1DialRedialsOnce: a relay still draining at the redial is Dial's
// error (ErrUnreachable, link.ErrGoAway): one redial, no loop.
func TestNF1DialRedialsOnce(t *testing.T) {
	l, _ := mint(t)
	old1, drained1 := drainingRelay(t)
	old2, drained2 := drainingRelay(t)
	var n atomic.Int32
	waits := []<-chan struct{}{drained1, drained2}
	serving := func(*dataplane.Mux) { <-waits[0]; waits = waits[1:] }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Dial(ctx, l.Address(), Options{DialRelay: restarting(old1, old2, &n), serving: serving})
	if !errors.Is(err, ErrUnreachable) || !errors.Is(err, link.ErrGoAway) {
		t.Fatalf("Dial: %v; want ErrUnreachable with link.ErrGoAway", err)
	}
	if got := n.Load(); got != 2 {
		t.Fatalf("%d data connections; want 2 (one redial)", got)
	}
}

// refusingRelay is a relay process that answers each open on one data
// connection with reason's refusal: RELAY_DRAINING is the old process of
// a restart whose agent already moved to the new one.
func refusingRelay(t *testing.T, reason relayv1.ErrorReason) func(context.Context, string) (net.Conn, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
		mux, err := dataplane.Accept(context.Background(), nc, window, "allow")
		if err != nil {
			return
		}
		_ = mux.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
			_ = s.AbortWith(dataplane.Refusal(reason, "refused"))
		})
	}()
	return func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
}

// TestNF1DialRedialsOnDrainingRefusal: an open the old process refuses
// as draining (its agent already moved to the new process) opens once
// more on a new data connection and reaches the new process; a second
// draining refusal is Dial's error (one redial), and "not served" is
// never redialled.
func TestNF1DialRedialsOnDrainingRefusal(t *testing.T) {
	l, _ := mint(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n atomic.Int32
	fresh, srvc, _ := fakeRelay(t, l)
	c, err := Dial(ctx, l.Address(), Options{DialRelay: restarting(refusingRelay(t, relayv1.ErrorReason_ERROR_REASON_RELAY_DRAINING), fresh, &n)})
	if err != nil {
		t.Fatalf("Dial across the relay's restart: %v", err)
	}
	_ = c.Close()
	if srv := <-srvc; srv != nil {
		_ = srv.Close()
	}
	if got := n.Load(); got != 2 {
		t.Fatalf("%d data connections; want 2 (the draining one, then the new process's)", got)
	}

	n.Store(0)
	_, err = Dial(ctx, l.Address(), Options{DialRelay: restarting(refusingRelay(t, relayv1.ErrorReason_ERROR_REASON_RELAY_DRAINING), refusingRelay(t, relayv1.ErrorReason_ERROR_REASON_RELAY_DRAINING), &n)})
	if !errors.Is(err, ErrRefused) || !errors.Is(err, errRelayDraining) {
		t.Fatalf("Dial with the relay still draining: %v; want ErrRefused, draining", err)
	}
	if got := n.Load(); got != 2 {
		t.Fatalf("%d data connections; want 2 (one redial)", got)
	}

	n.Store(0)
	_, err = Dial(ctx, l.Address(), Options{DialRelay: restarting(refusingRelay(t, relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE), fresh, &n)})
	if !errors.Is(err, ErrNotServed) {
		t.Fatalf("Dial of an address not served: %v; want ErrNotServed", err)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("%d data connections; want 1 (no redial)", got)
	}
}
