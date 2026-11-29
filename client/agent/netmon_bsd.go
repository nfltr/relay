// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package agent

import (
	"os"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// newNetMonitor: the route socket.
func newNetMonitor() (NetMonitor, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return startFileMonitor(os.NewFile(uintptr(fd), "route"), routeChange), nil
}

// routeChange: b holds an address or interface message, or a network
// route's add, delete or change (a host route's, as the neighbour cache
// makes all the time, is none).
func routeChange(b []byte) bool {
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return false
	}
	for _, m := range msgs {
		switch m := m.(type) {
		case *route.InterfaceAddrMessage, *route.InterfaceMessage:
			return true
		case *route.RouteMessage:
			if (m.Type == unix.RTM_ADD || m.Type == unix.RTM_DELETE || m.Type == unix.RTM_CHANGE) && m.Flags&unix.RTF_HOST == 0 {
				return true
			}
		}
	}
	return false
}
