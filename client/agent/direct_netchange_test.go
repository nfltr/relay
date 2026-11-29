// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// fakeNetMonitor is a test's NetMonitor: fire is a change.
type fakeNetMonitor struct{ *netSignal }

func (m fakeNetMonitor) Changes() <-chan struct{} { return m.ch }
func (m fakeNetMonitor) Close() error             { m.end(); return nil }

// netRig is a direct rig whose client watches a fake monitor and whose
// route toward the agent leaves from *src (the host's routing's stand-in).
type netRig struct {
	*directRig
	mon      fakeNetMonitor
	src      atomic.Pointer[netip.Addr]
	rechecks atomic.Int32 // NetChange calls: the relay link's re-check
}

func newNetRig(t *testing.T) *netRig {
	r := &netRig{directRig: newDirectRig(t, DirectOn), mon: fakeNetMonitor{newNetSignal()}}
	a := netip.MustParseAddr("192.0.2.10")
	r.src.Store(&a)
	d := r.d
	d.source = func(netip.AddrPort) (netip.Addr, bool) { return *r.src.Load(), true }
	d.cfg.NetMonitor, d.cfg.NetChange = r.mon, func() { r.rechecks.Add(1) }
	d.watched = make(chan struct{})
	go d.watch(r.mon.Changes())
	t.Cleanup(func() { _ = r.mon.Close(); <-d.watched })
	return r
}

// move: the host's route toward the agent now leaves from a, and the
// monitor reports a change.
func (r *netRig) move(a string) {
	n := netip.MustParseAddr(a)
	r.src.Store(&n)
	r.mon.fire()
}

// TestDirectNetChangeReChecks (lane NETCHANGE, nfltr's NAT lab row
// nfltr-netchange): the client's own address changes mid transfer. Its
// monitor's re-check closes the direct connection the change killed: the
// session is relayed at once (not after quiclink's 4.5 s liveness), and
// the pair punches again at once from the new address (not after the
// 20 s backoff). Before the monitor nothing noticed here: the loopback
// connection lives on, and the test fails at its first bound.
func TestDirectNetChangeReChecks(t *testing.T) {
	r := newNetRig(t)
	_, tc, events := r.session(t)
	echo(t, tc, 8<<20, func() {
		waitPath(t, events, PathDirect)
		t0 := time.Now()
		r.move("192.0.2.20")
		e := nextPath(t, events, 1500*time.Millisecond)
		if e.Path != PathRelayed || e.Reason != ReasonDirectLost {
			t.Fatalf("after the change: %+v, want relayed %s", e, ReasonDirectLost)
		}
		fell := time.Since(t0)
		if e = nextPath(t, events, 3*time.Second); e.Path != PathDirect {
			t.Fatalf("after the fallback: %+v, want direct", e)
		}
		t.Logf("client's change: relayed after %s, direct again after %s", fell.Round(time.Millisecond), time.Since(t0).Round(time.Millisecond))
	})
	if n := r.rechecks.Load(); n != 1 {
		t.Fatalf("relay re-checks %d, want 1", n)
	}
	if st := r.d.Stats(); st.Punches["ok"] != 2 {
		t.Fatalf("punches %v, want 2 ok", st.Punches)
	}
}

// TestDirectNetChangeSameRouteStays: a change that leaves the route
// toward the agent as it was (another interface's address) keeps the
// direct connection: no fallback, no punch.
func TestDirectNetChangeSameRouteStays(t *testing.T) {
	r := newNetRig(t)
	_, tc, events := r.session(t)
	echo(t, tc, 4<<20, func() {
		waitPath(t, events, PathDirect)
		r.move("192.0.2.10")
		select {
		case e := <-events:
			t.Fatalf("path event %+v after a change that moved no route", e)
		case <-time.After(time.Second):
		}
	})
	if st := r.d.Stats(); st.Punches["ok"] != 1 {
		t.Fatalf("punches %v, want 1 ok", st.Punches)
	}
}

// TestDirectNetChangeFlapBounded: an interface flapping every 150 ms for
// 1.5 s makes at most one re-check per netSettle and one punch per
// netRepunch per pair: no storm of punches through the relay.
func TestDirectNetChangeFlapBounded(t *testing.T) {
	r := newNetRig(t)
	_, tc, events := r.session(t)
	echo(t, tc, 8<<20, func() {
		waitPath(t, events, PathDirect)
		for i := range 10 {
			r.move([]string{"192.0.2.20", "192.0.2.10"}[i%2])
			time.Sleep(150 * time.Millisecond)
		}
	})
	n := uint64(0)
	for _, k := range r.d.Stats().Punches {
		n += k
	}
	// the first punch, one at the first change, at most one more within
	// the next netRepunch (2 s) of flapping
	if n > 3 {
		t.Fatalf("%d punches in 1.5 s of flapping, want at most 3 (%v)", n, r.d.Stats().Punches)
	}
	if c := r.rechecks.Load(); c < 2 || c > 10 {
		t.Fatalf("%d re-checks for 10 changes 150 ms apart (settle %s)", c, netSettle)
	}
}

// nextPath is the session's next path event within bound.
func nextPath(t *testing.T, events <-chan PathEvent, bound time.Duration) PathEvent {
	t.Helper()
	select {
	case e := <-events:
		return e
	case <-time.After(bound):
		t.Fatalf("no path event within %s", bound)
	}
	return PathEvent{}
}

// TestPollMonitorSeesAnAddressChange: the poll adapter (Windows and the
// rest) reports a change of the interface addresses, and nothing else.
func TestPollMonitorSeesAnAddressChange(t *testing.T) {
	var addrs atomic.Pointer[[]netip.Addr]
	a := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	addrs.Store(&a)
	m, err := newPollMonitor(10*time.Millisecond, func() ([]netip.Addr, error) { return *addrs.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close() //nolint:errcheck
	select {
	case <-m.Changes():
		t.Fatal("a change with none")
	case <-time.After(100 * time.Millisecond):
	}
	b := []netip.Addr{netip.MustParseAddr("192.0.2.20")}
	addrs.Store(&b)
	select {
	case <-m.Changes():
	case <-time.After(time.Second):
		t.Fatal("no change seen")
	}
}

// TestNetMonitorOpensAndCloses: this OS's adapter opens and its Close
// ends its reader (the leak check sees no goroutine left).
func TestNetMonitorOpensAndCloses(t *testing.T) {
	m, err := NewNetMonitor()
	if err != nil {
		t.Skipf("no monitor here: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-m.Changes(); ok {
		<-m.Changes() // a change before the close; then closed
	}
}
