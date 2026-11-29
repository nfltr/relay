// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// TestNATKindOfEachEDM: an end is easy when its two observers answered
// the same mapping, hard when they answered different ones, unknown
// before a second answer.
func TestNATKindOfEachEDM(t *testing.T) {
	easy, hard := false, true
	for _, c := range []struct {
		edm  *bool
		want string
	}{{&easy, NATEasy}, {&hard, NATHard}, {nil, NATUnknown}} {
		if got := natKind(c.edm); got != c.want {
			t.Errorf("natKind(%v) = %q, want %q", c.edm, got, c.want)
		}
	}
}

// TestNATUnknownWhenAnObserverIsMissing: measureEDM with no second
// observer (an address with no port; a port + 1 that never answers)
// leaves the end unknown, its NAT pair named so.
func TestNATUnknownWhenAnObserverIsMissing(t *testing.T) {
	ep, err := NewDirectEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close() //nolint:errcheck
	first := netip.MustParseAddrPort("192.0.2.1:4000")
	ep.measureEDM(t.Context(), "relay.test", &tls.Config{InsecureSkipVerify: true}, first) // #nosec G402 -- nothing is dialled // no port: no second observer
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	ep.measureEDM(ctx, blackhole(t), &tls.Config{InsecureSkipVerify: true}, first) // #nosec G402 -- nothing answers // the second observer never answers
	if got := natKind(ep.edmOf()); got != NATUnknown {
		t.Fatalf("an end with one observer is %q, want %q", got, NATUnknown)
	}
	if got := natPair(ep.edmOf(), nil); got != "unknown-unknown" {
		t.Fatalf("natPair = %q, want unknown-unknown", got)
	}
}

// TestNATPairSixValues: the pair label is unordered (a-b == b-a) and
// takes exactly six values over the 3x3 kinds; a seventh fails here.
func TestNATPairSixValues(t *testing.T) {
	easy, hard := false, true
	edms := []*bool{&easy, &hard, nil}
	var seen []string
	for _, a := range edms {
		for _, b := range edms {
			p := natPair(a, b)
			if q := natPair(b, a); p != q {
				t.Errorf("natPair(%v, %v) = %q but natPair(%v, %v) = %q", a, b, p, b, a, q)
			}
			if !slices.Contains(seen, p) {
				seen = append(seen, p)
			}
		}
	}
	slices.Sort(seen)
	want := []string{"easy-easy", "easy-hard", "easy-unknown", "hard-hard", "hard-unknown", "unknown-unknown"}
	if !slices.Equal(seen, want) {
		t.Fatalf("NAT pairs %v, want the six %v", seen, want)
	}
}

// TestDirectPathEventNamesTheNATPair: a session's direct path event
// carries the pair's kinds at its punch, the client's and the agent's
// (its offer's) EDM.
func TestDirectPathEventNamesTheNATPair(t *testing.T) {
	r := newDirectRig(t, DirectOn)
	r.d.ep.edm.Store(edmHard)
	r.l.targets.services.direct.ep.edm.Store(edmEasy)
	_, tc, events := r.session(t)
	var e PathEvent
	echo(t, tc, 1<<16, func() { e = waitPath(t, events, PathDirect) })
	if e.NAT != "easy-hard" {
		t.Fatalf("path event NAT %q, want easy-hard", e.NAT)
	}
}
