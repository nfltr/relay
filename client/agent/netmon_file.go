// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package agent

import (
	"errors"
	"os"
	"syscall"
)

// fileMonitor reads an OS socket of change messages (rtnetlink, the route
// socket), opened non-blocking so that Close ends the read.
type fileMonitor struct {
	*netSignal
	f    *os.File
	done chan struct{}
}

// startFileMonitor reads f until it is closed; changed says whether a
// read's messages are a change of ours.
func startFileMonitor(f *os.File, changed func([]byte) bool) *fileMonitor {
	m := &fileMonitor{netSignal: newNetSignal(), f: f, done: make(chan struct{})}
	go func() {
		defer close(m.done)
		defer m.end()
		b := make([]byte, 64<<10)
		for {
			n, err := f.Read(b)
			if err != nil {
				if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
					m.fire() // ENOBUFS: messages lost, any of them a change
					continue
				}
				return // closed
			}
			if changed(b[:n]) {
				m.fire()
			}
		}
	}()
	return m
}

func (m *fileMonitor) Changes() <-chan struct{} { return m.ch }

func (m *fileMonitor) Close() error {
	err := m.f.Close()
	<-m.done
	return err
}
