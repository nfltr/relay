// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"net"
	"net/netip"
	"slices"

	"github.com/nfltr/relay/client/agent"
)

// A network change of this host's (agent.NetMonitor, lane NETCHANGE): a
// direct client re-checks its direct paths, and first the Dialer's
// connections to the relay (relayChanged), so that the sessions falling
// back dial the relay from the new address at once instead of opening on
// a connection that died with the old one (nfltr
// docs/decisions/iroh-lab-2026-11-29.md, row nfltr-netchange).

// netMonitor is a direct client's monitor of this host's network
// (agent.NewNetMonitor); nil when none opens here: its paths' liveness
// timers notice a change, as before.
func netMonitor() agent.NetMonitor {
	m, err := agent.NewNetMonitor()
	if err != nil {
		return nil
	}
	return m
}

// keepRelayConn records c, a TCP connection to the relay (or its proxy),
// for relayChanged; connections closed since are dropped.
func (d *Dialer) keepRelayConn(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	d.rmu.Lock()
	defer d.rmu.Unlock()
	for k := range d.relayConns {
		if connClosed(k) {
			delete(d.relayConns, k)
		}
	}
	d.relayConns[tc] = struct{}{}
}

// relayChanged closes each connection to the relay whose local address
// this host no longer has: TCP does not move, every byte on it is lost,
// and its liveness would notice only seconds later. A connection whose
// address stays is kept, whatever else changed.
func (d *Dialer) relayChanged() {
	have, err := d.hostAddrs()
	if err != nil {
		return
	}
	d.rmu.Lock()
	defer d.rmu.Unlock()
	for c := range d.relayConns {
		la, ok := c.LocalAddr().(*net.TCPAddr)
		switch {
		case connClosed(c):
		case ok && slices.Contains(have, la.AddrPort().Addr().Unmap()):
			continue
		default:
			_ = c.Close()
		}
		delete(d.relayConns, c)
	}
}

// connClosed: c was closed (its descriptor is gone).
func connClosed(c *net.TCPConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return true
	}
	return rc.Control(func(uintptr) {}) != nil
}

// hostAddrs is this host's interface addresses.
func hostAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(as))
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out, nil
}
