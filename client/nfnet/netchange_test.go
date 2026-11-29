// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestRelayChangedClosesConnsWhoseAddressIsGone (lane NETCHANGE): on a
// network change the Dialer closes its relay connections whose local
// address the host no longer has (their liveness would notice seconds
// later), keeps those whose address stays, and forgets closed ones.
func TestRelayChangedClosesConnsWhoseAddressIsGone(t *testing.T) {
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
	d, err := NewDialer(Config{Relay: ln.Addr().String(), Plaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() //nolint:errcheck
	have := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	d.hostAddrs = func() ([]netip.Addr, error) { return have, nil }
	dial := func() net.Conn {
		c, err := d.dialRelay(t.Context(), ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	kept, gone, closed := dial(), dial(), dial()
	defer kept.Close() //nolint:errcheck
	_ = closed.Close()
	d.relayChanged() // every address still here
	if n := len(d.relayConns); n != 2 {
		t.Fatalf("%d connections recorded, want 2 (the closed one forgotten)", n)
	}
	_ = kept.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := kept.Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("a connection whose address stays: read %v, want it open", err)
	}
	have = nil // 127.0.0.1 gone: both left from it
	d.relayChanged()
	for name, c := range map[string]net.Conn{"kept": kept, "gone": gone} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || !isClosed(err) {
			t.Fatalf("%s: read %v, want the connection closed", name, err)
		}
	}
	if n := len(d.relayConns); n != 0 {
		t.Fatalf("%d connections recorded after the change", n)
	}
}

func isClosed(err error) bool { return err != nil && !isTimeout(err) }

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
