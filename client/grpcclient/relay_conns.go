// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcclient

import (
	"net"
	"net/netip"
	"slices"
	"sync"
)

// relayConns is every TCP connection to the relay (or its proxy) this
// package dialed (NewClientConn's and NewMTLSClientConn's, DialConn's),
// for CloseRelayConnsNotOn; connections closed since are dropped.
var relayConns = struct {
	sync.Mutex
	m map[*net.TCPConn]struct{}
}{m: map[*net.TCPConn]struct{}{}}

// keepRelayConn records c when it is TCP.
func keepRelayConn(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	relayConns.Lock()
	defer relayConns.Unlock()
	for k := range relayConns.m {
		if connClosed(k) {
			delete(relayConns.m, k)
		}
	}
	relayConns.m[tc] = struct{}{}
}

// CloseRelayConnsNotOn closes each TCP connection to the relay this
// package dialed in this process whose local address is not in have (the
// host's addresses after a network change: agent.NetMonitor). TCP does not
// move, so every byte on such a connection is lost and only its liveness
// would notice, seconds later; closed, it fails its gRPC stream or agent
// link at once and its owner redials from the new address (nfltr
// docs/decisions/network-faults-harness-2026-10-26.md, lane NATREBIND). A
// connection whose address stays is kept. It returns how many it closed
// and how many open ones it kept.
func CloseRelayConnsNotOn(have []netip.Addr) (closed, kept int) {
	relayConns.Lock()
	defer relayConns.Unlock()
	for c := range relayConns.m {
		la, ok := c.LocalAddr().(*net.TCPAddr)
		switch {
		case connClosed(c):
		case ok && slices.Contains(have, la.AddrPort().Addr().Unmap()):
			kept++
			continue
		default:
			_ = c.Close()
			closed++
		}
		delete(relayConns.m, c)
	}
	return closed, kept
}

// connClosed: c was closed (its descriptor is gone).
func connClosed(c *net.TCPConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return true
	}
	return rc.Control(func(uintptr) {}) != nil
}
