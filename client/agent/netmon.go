// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// NetMonitor reports this host's own network changes: an address added or
// removed, an interface up or down, a route changed (nfltr
// docs/decisions/iroh-lab-2026-11-29.md "React to our own network
// change"). A DirectClient given one re-checks its paths on each change
// instead of waiting for their liveness timers (DirectClientConfig). The
// OS adapters (NewNetMonitor): rtnetlink on Linux, the route socket on
// macOS and the BSDs, a poll of the interface addresses elsewhere
// (Windows included).
type NetMonitor interface {
	// Changes gets a value after one or more changes (a full channel
	// drops the next: the receiver re-checks everything anyway); it is
	// closed once the monitor is.
	Changes() <-chan struct{}
	Close() error
}

// NewNetMonitor opens this OS's monitor: Linux's rtnetlink groups (links,
// addresses, routes), the route socket on macOS and the BSDs (its address,
// interface and network route messages), else a poll of the interface
// addresses every netPoll. An error: none here (the caller's paths go on
// with their liveness timers).
func NewNetMonitor() (NetMonitor, error) { return newNetMonitor() }

// netPoll is how often the poll adapter reads the interface addresses: a
// change is seen within it (Windows: no route socket here).
const netPoll = 2 * time.Second

// netSignal is a monitor's channel: one pending value at most, closed once.
type netSignal struct {
	ch   chan struct{}
	once sync.Once
}

func newNetSignal() *netSignal { return &netSignal{ch: make(chan struct{}, 1)} }

func (s *netSignal) fire() {
	select {
	case s.ch <- struct{}{}:
	default:
	}
}

func (s *netSignal) end() { s.once.Do(func() { close(s.ch) }) }

// pollMonitor compares addrs' answer every period.
type pollMonitor struct {
	*netSignal
	stop chan struct{}
	done chan struct{}
}

func newPollMonitor(period time.Duration, addrs func() ([]netip.Addr, error)) (*pollMonitor, error) {
	last, err := addrs()
	if err != nil {
		return nil, err
	}
	m := &pollMonitor{netSignal: newNetSignal(), stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(m.done)
		defer m.end()
		t := time.NewTicker(period)
		defer t.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-t.C:
			}
			now, err := addrs()
			if err == nil && !slices.Equal(now, last) {
				last = now
				m.fire()
			}
		}
	}()
	return m, nil
}

func (m *pollMonitor) Changes() <-chan struct{} { return m.ch }

func (m *pollMonitor) Close() error {
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
	<-m.done
	return nil
}

// hostAddrs is this host's interface addresses, sorted.
func hostAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(as))
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out, nil
}

// routeSource is the source address this host's routing picks toward
// peer now (a connected UDP socket's: no packet is sent); false when no
// route goes there.
func routeSource(peer netip.AddrPort) (netip.Addr, bool) {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(peer))
	if err != nil {
		return netip.Addr{}, false
	}
	defer c.Close() //nolint:errcheck
	a := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	return a, a.IsValid() && !a.IsUnspecified()
}
