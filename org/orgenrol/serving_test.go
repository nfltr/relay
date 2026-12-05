// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"testing"
	"time"
)

// Serving's probe (nfltr org status) holds the serve lock for an instant:
// a Service starting meanwhile (its try of the lock, as HoldServeLock's)
// still takes it, never ErrServing (nfltr up would serve no issuer for
// its retry's minute).
func TestServingProbeNeverStopsAStartingIssuer(t *testing.T) {
	o := newOrg(t, time.Now())
	stop, probed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(probed)
		for {
			select {
			case <-stop:
				return
			default:
				Serving(o.dir)
			}
		}
	}()
	defer func() { close(stop); <-probed }()
	for i := range 2000 {
		unlock, err := tryServeLock(o.dir, false)
		if err != nil {
			t.Fatalf("try %d: %v", i, err)
		}
		unlock()
	}
}
