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
