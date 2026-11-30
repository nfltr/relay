// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build enroltrace

package orgid

import (
	"runtime"
	"testing"
)

// A verifier's trace id is never another verifier's, also after the first
// is collected: TraceEnrol.tla keys a verifier's CRLs by it, so a reused id
// reads as one verifier taking CRL 1 twice (accept-older-crl, a false
// RevokedMachineRefused; lane ENROLTRACE).
func TestTraceIDNotReusedAfterGC(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		id := traceID(new(Verifier))
		if seen[id] {
			t.Fatalf("verifier %d got the id %s of a collected one", i, id)
		}
		seen[id] = true
		runtime.GC()
	}
}
