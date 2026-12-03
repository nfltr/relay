// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// TestAgentRedialsAtOnceWhenItsAddressGoes: the host's address the
// agent's relay connection was dialled from goes (nfltr network-faults
// nat-rebind: the host moved to another network). The relay never ends
// the old connection and TCP gives no error, so before the network-change handling only
// the liveness timers noticed (about 15 s; this fake relay sends no
// heartbeat, so never). The agent must redial within a second of the
// change; a change that leaves its address in place must not.
func TestAgentRedialsAtOnceWhenItsAddressGoes(t *testing.T) {
	f := &fakeRelay{connected: make(chan struct{}, 4)}
	addr, stop := startFakeRelay(t, "127.0.0.1:0", f)
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mon := fakeNetMonitor{newNetSignal()}
	var host atomic.Pointer[[]netip.Addr]
	setHost := func(as ...string) {
		v := []netip.Addr{}
		for _, a := range as {
			v = append(v, netip.MustParseAddr(a))
		}
		host.Store(&v)
	}
	a := New(Config{ServerAddr: addr, AgentID: "rebind", Retries: 12, Logger: slog.New(slog.DiscardHandler)}).(*agent)
	a.netMonitor = func() (NetMonitor, error) { return mon, nil }
	a.hostAddrs = func() ([]netip.Addr, error) { return *host.Load(), nil }
	if err := a.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	waitConnected(t, f, 5*time.Second, "first connection")

	// A change that leaves the loopback address: the connection stays.
	setHost("127.0.0.1", "192.0.2.7")
	mon.fire()
	select {
	case <-f.connected:
		t.Fatal("the agent redialled after a change that kept its address")
	case <-time.After(time.Second):
	}
	if a.park.goneFor() != 0 {
		t.Fatal("the park says the TCP connections are gone after a change that kept the address")
	}

	// The address goes: the agent redials at once.
	setHost("192.0.2.7")
	mon.fire()
	if took := waitConnected(t, f, 10*time.Second, "after the address went"); took > time.Second {
		t.Errorf("redialled %v after the change; want under 1 s (not the liveness bound)", took)
	}
	// Its next primary says the old TCP connections are gone, so the relay
	// closes the agent link's old one now (relay-core resumeToken).
	a.park.park(parkedLink{token: "t", node: &drainCount{}, acc: &linkAccept{}})
	if kv := a.park.resumeHeaders(); len(kv) != 4 || kv[0] != linkResumeHeader || kv[1] != "t" || kv[2] != linkGoneHeader {
		t.Errorf("resume headers %q after the address went: want the token and %s", kv, linkGoneHeader)
	}
	if st := a.Stats(); st.Reconnects.Lost != 1 {
		t.Errorf("reconnects %+v: want the one lost connection", st.Reconnects)
	}
	cancel()
	<-a.Done()
}
