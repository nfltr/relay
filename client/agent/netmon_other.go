// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package agent

// newNetMonitor: the interface addresses polled every netPoll (Windows
// and the rest: no route socket read here).
func newNetMonitor() (NetMonitor, error) {
	m, err := newPollMonitor(netPoll, hostAddrs)
	if err != nil {
		return nil, err
	}
	return m, nil
}
