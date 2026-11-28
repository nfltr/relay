// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/relay/client/internal/leakcheck"
	"github.com/nfltr/relay/client/nf1"
)

// closeTestDirect ends a test's direct server as ServiceTable.Close does
// (its stop resets the sessions it holds, then its node and socket close)
// and waits for every session to end: a session whose peer no longer
// answers ends only at its detach bound after the reset, and its
// registerSession goroutine must not outlive the test (lane RELAYLEAK).
func closeTestDirect(d *directServer) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d.stop(ctx)
	_ = d.node.Drain(ctx)
	_ = d.ep.Close()
	for _, s := range d.liveSessions() {
		<-s.c.Done()
	}
}

// TestDirectTableCleanupEndsItsSessions (lane RELAYLEAK): the test tables'
// cleanups drained the node and closed the socket but never stopped the
// server, so a session whose peer no longer answered (a client torn down
// before its end reached the agent, as a loaded CI VM does) outlived the
// test by its detach bound: leakcheck failed on registerSession's
// goroutine. A test table's cleanup ends every session it holds.
func TestDirectTableCleanupEndsItsSessions(t *testing.T) {
	var s *pathswitch.Conn
	var dead net.Conn
	t.Run("table", func(t *testing.T) {
		lis, _, err := nf1.Mint("relay.example")
		if err != nil {
			t.Fatal(err)
		}
		table := nf1Table(t, lis, echoTarget(t), DirectOn)
		var sc net.Conn
		sc, dead = net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, dead) }() // the path delivers; the peer never answers
		s = pathswitch.Server(pathStream{Conn: sc}, PathRelayed, pathswitch.Config{Detach: 100 * time.Millisecond})
		table.direct.registerSession(&directSession{c: s})
	})
	defer dead.Close() //nolint:errcheck
	select {
	case <-s.Done():
	case <-time.After(leakcheck.Wait):
		t.Fatalf("the table's session still runs %v after its test ended", leakcheck.Wait)
	}
}
