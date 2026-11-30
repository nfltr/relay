// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcclient

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestCloseRelayConnsNotOn: a DialConn connection (the agent link's) is
// closed once the host no longer has its local address, and kept while it
// does (lane NATREBIND).
func TestCloseRelayConnsNotOn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() //nolint:errcheck
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c, err := DialConn(context.Background(), false, nil, "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	loop, other := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.7")

	if closed, kept := CloseRelayConnsNotOn([]netip.Addr{loop, other}); closed != 0 || kept < 1 {
		t.Fatalf("closed %d, kept %d: want none closed, this one kept", closed, kept)
	}
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("a connection whose address stays: read %v, want it open (a timeout)", err)
	}
	if closed, kept := CloseRelayConnsNotOn([]netip.Addr{other}); closed < 1 || kept != 0 {
		t.Fatalf("closed %d, kept %d: want this one closed, none kept", closed, kept)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("a connection whose address went: read %v, want it closed", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
