// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"time"

	"github.com/nfltr/relay/client/grpcclient"
)

// A network change of this agent's host (lane NATREBIND): its TCP
// connections to the relay (the primary gRPC stream, the agent link's
// connections) are bound to the address they were dialled from, and when
// that address goes (the host moved to another network, a NAT rebinding
// its host saw) nothing more crosses them and nothing says so: only the
// agent link's liveness noticed, 15 s later (LivenessDefault), and the
// agent was back about 20 s after the change (nfltr network-faults
// nat-rebind). On each change, once its burst settled (netSettle), the
// agent closes each such connection (grpcclient.CloseRelayConnsNotOn), so
// its stream fails at once and the agent redials from the new address on
// its relay redial schedule (relayoutage.RedialDelay, 250 ms first); its
// agent link resumes on the new primary (linkPark), which tells the relay
// to close the link's old TCP connections (linkGoneHeader). A connection whose
// address stays is kept, QUIC's too (it migrates). Without a monitor (none
// opens here) the liveness timers notice, as before.

// watchNet re-checks the agent's relay connections on each change of its
// host's network until ctx ends.
func (a *agent) watchNet(ctx context.Context) {
	m, err := a.netMonitor()
	if err != nil || m == nil {
		return
	}
	context.AfterFunc(ctx, func() { _ = m.Close() })
	go func() {
		ch := m.Changes()
		for range ch {
			t := time.NewTimer(netSettle)
			for settled := false; !settled; {
				select {
				case _, ok := <-ch:
					if !ok {
						t.Stop()
						return
					}
				case <-t.C:
					settled = true
				}
			}
			have, err := a.hostAddrs()
			if err != nil {
				continue
			}
			n, kept := grpcclient.CloseRelayConnsNotOn(have)
			if n == 0 {
				continue
			}
			// The next primary tells the relay its old TCP connections are
			// gone (linkGoneHeader) only when none was kept: the relay
			// closes every TCP one bound before.
			at := time.Now()
			if kept > 0 {
				at = time.Time{}
			}
			a.park.tcpGone(at)
			a.logger.Info("network changed: closed the relay connections from an address this host no longer has; reconnecting", "closed", n, "kept", kept)
		}
	}()
}
