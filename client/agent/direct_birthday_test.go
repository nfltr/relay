// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
)

// TestBirthdaySprayRoleOnlyEasyHard: a spray only when both ends' EDM is
// known and exactly one is hard; the hard side opens the auxiliary
// sockets (Birthday.tla SprayOnlyEasyHard).
func TestBirthdaySprayRoleOnlyEasyHard(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		client, agent *bool
		want          string
	}{
		{&no, &yes, sprayAgentHard},
		{&yes, &no, sprayClientHard},
		{&yes, &yes, ""},
		{&no, &no, ""},
		{nil, &yes, ""},
		{&yes, nil, ""},
		{nil, nil, ""},
	} {
		if got := sprayRole(c.client, c.agent); got != c.want {
			t.Errorf("sprayRole(%v, %v) = %q, want %q", c.client, c.agent, got, c.want)
		}
	}
}

// TestBirthdaySprayOncePerPairPerBound: a pair sprays at most once per
// birthdayEvery; another pair is not held back.
func TestBirthdaySprayOncePerPairPerBound(t *testing.T) {
	var s sprayed
	t0 := time.Now()
	if !s.take("a", t0) || s.take("a", t0.Add(birthdayEvery-time.Second)) {
		t.Fatal("a second spray of one pair within the bound")
	}
	if !s.take("b", t0) {
		t.Fatal("another pair held back")
	}
	if !s.take("a", t0.Add(birthdayEvery)) {
		t.Fatal("no spray once the bound passed")
	}
}

// TestBirthdaySprayKeyOfAnAnonymousDiallerIsItsTarget: a dialler with a
// certificate is limited by it; one without (an anonymous visitor) by
// the address the spray aims at, so two anonymous diallers at different
// addresses each get a spray, while one address (a victim a dialler names
// as its reflexive) still gets at most one per birthdayEvery, whatever
// port is named.
func TestBirthdaySprayKeyOfAnAnonymousDiallerIsItsTarget(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:4000")
	b := netip.MustParseAddrPort("192.0.2.2:4000")
	a2 := netip.MustParseAddrPort("192.0.2.1:5000")
	if sprayKey("", a) == sprayKey("", b) {
		t.Fatal("two anonymous diallers at different addresses share a spray")
	}
	if sprayKey("", a) != sprayKey("", a2) {
		t.Fatal("one address gets a spray per port named")
	}
	if sprayKey("cert", a) != sprayKey("cert", b) || sprayKey("cert", a) == sprayKey("", a) {
		t.Fatal("a certificate's diallers not limited by the certificate")
	}
}

// TestBirthdaySecondObserverIsTheNextPort: relay-server's second QAD
// observer, the agent link's port + 1.
func TestBirthdaySecondObserverIsTheNextPort(t *testing.T) {
	for in, want := range map[string]string{"relay:8443": "relay:8444", "[2001:db8::1]:443": "[2001:db8::1]:444", "relay": "", "relay:65535": ""} {
		if got := secondObserver(in); got != want {
			t.Errorf("secondObserver(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestBirthdaySprayOnlyThePeersOfferedAddress: the spray's target is the
// reflexive address the peer's control message named, a unicast address
// and port; a broadcast, multicast or unspecified one would reach third
// parties, and none is sprayed (Birthday.tla SprayOnlyPeer; mutant
// spray-any-addr).
func TestBirthdaySprayOnlyThePeersOfferedAddress(t *testing.T) {
	e := &DirectEndpoint{}
	if a, ok := e.sprayTarget("203.0.113.7:5000"); !ok || a != netip.MustParseAddrPort("203.0.113.7:5000") {
		t.Fatalf("target %v %v, want the offered 203.0.113.7:5000", a, ok)
	}
	for _, bad := range []string{"", "255.255.255.255:5000", "224.0.0.1:5000", "0.0.0.0:5000", "[ff02::1]:5000", "[::]:5000", "203.0.113.7:0", "203.0.113.7"} {
		if a, ok := e.sprayTarget(bad); ok {
			t.Errorf("target %v from %q, want none", a, bad)
		}
	}
}

// TestBirthdaySprayBound: at most n probes, at most rate a tick, each
// tagged, to the target only (Birthday.tla SprayBound; mutants
// spray-no-cap, spray-no-pace).
func TestBirthdaySprayBound(t *testing.T) {
	rx, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close() //nolint:errcheck
	e, err := NewDirectEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()                                    //nolint:errcheck
	port := uint16(rx.LocalAddr().(*net.UDPAddr).Port) // #nosec G115 -- a UDP port
	e.bk.guess = func() uint16 { return port }
	tag := []byte("0123456789abcdef")
	const n, rate, tick = 25, 10, 20 * time.Millisecond
	var got atomic.Int64
	go func() {
		b := make([]byte, 64)
		for {
			k, _, err := rx.ReadFrom(b)
			if err != nil {
				return
			}
			if k == probeLen && b[0] == 0 && string(b[1:k]) == string(tag) {
				got.Add(1)
			}
		}
	}()
	t0 := time.Now()
	sent := e.spray(context.Background(), netip.MustParseAddr("127.0.0.1"), tag, n, rate, tick, traceBirthday(nil, "", netip.Addr{}))
	took := time.Since(t0)
	if sent != n {
		t.Fatalf("sent %d probes, want %d", sent, n)
	}
	// n/rate rounded up ticks: the last tick's wait is part of it.
	if min := tick * ((n + rate - 1) / rate); took < min {
		t.Fatalf("%d probes in %v: faster than %d a tick (%v at least)", n, took, rate, min)
	}
	deadline := time.Now().Add(2 * time.Second)
	for got.Load() < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // any extra probe arrives too
	if g := got.Load(); g != n {
		t.Fatalf("received %d probes, want %d", g, n)
	}
}

// openAuxRange opens k auxiliary sockets on consecutive ports, retrying
// other bases while one is taken; base is the first port.
func openAuxRange(t *testing.T, k int, tag []byte, tr birthdayTrace) (*auxSet, int) {
	t.Helper()
	for range 50 {
		base := 20000 + rand.N(40000) // #nosec G404 -- a test's port range
		if set, err := openAux(k, base, tag, tr); err == nil {
			return set, base
		}
	}
	t.Fatal("no free range of auxiliary ports")
	return nil, 0
}

// TestBirthdayAuxClosedAtTheReturn: at the return only the won socket is
// open, none when none won (Birthday.tla AuxClosed; mutant keep-aux).
func TestBirthdayAuxClosedAtTheReturn(t *testing.T) {
	tag := []byte("0123456789abcdef")
	set, _ := openAuxRange(t, 4, tag, birthdayTrace{})
	if !set.keep(set.socks[1]) || set.keep(set.socks[2]) {
		t.Fatal("keep: not exactly one won socket")
	}
	set.closeOthers()
	if n := set.openSockets(); n != 1 || set.socks[1].closed.Load() {
		t.Fatalf("%d sockets open after a win (the won one closed: %v), want the won one only", n, set.socks[1].closed.Load())
	}
	set.socks[1].close()
	lost, _ := openAuxRange(t, 4, tag, birthdayTrace{})
	lost.closeOthers()
	if n := lost.openSockets(); n != 0 {
		t.Fatalf("%d sockets open after a spray without a win, want none", n)
	}
}

// TestBirthdayHardClientGoesDirectOnTheWonSocket: a hard client's
// auxiliary sockets probe the agent; the agent, the easy side, sprays the
// client's address; the socket a probe hits dials the agent from its own
// transport, and that connection runs on it; every other socket is closed
// at the return, the won one once the connection ends (Birthday.tla
// DirectIfHit, AuxClosed, OneConnection). The ports are guessed from the
// sockets' range, so a hit comes within the bound.
func TestBirthdayHardClientGoesDirectOnTheWonSocket(t *testing.T) {
	o := newTestOrg(t)
	cert := o.machine(t, "web", nil, time.Hour, false)
	agentEP, err := NewDirectEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer agentEP.Close() //nolint:errcheck
	ln, err := agentEP.tr.Listen(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		NextProtos: []string{quiclink.ALPNEndAck, quiclink.ALPNChain, quiclink.ALPN}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	go func() {
		for {
			if _, err := ln.Accept(context.Background()); err != nil {
				return
			}
		}
	}()
	clientEP, err := NewDirectEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	const k = 8
	clientEP.bk.k = k
	clientEP.loopback, agentEP.loopback = true, true // the test's addresses
	d := &DirectClient{ep: clientEP}
	defer clientEP.Close() //nolint:errcheck
	tag := []byte("fedcba9876543210")
	agentAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(agentEP.pc.LocalAddr().(*net.UDPAddr).Port)) // #nosec G115 -- a UDP port

	var base int
	var set *auxSet
	for range 50 {
		base = 20000 + rand.N(40000) // #nosec G404 -- a test's port range
		clientEP.bk.auxBase = base
		if set, err = d.sprayAux(agentAddr.String(), tag); err == nil {
			break
		}
	}
	if set == nil {
		t.Fatal("no free range of auxiliary ports")
	}
	agentEP.edm.Store(edmEasy)
	agentEP.bk.n = 64
	agentEP.bk.guess = func() uint16 { return uint16(base + rand.N(4*k)) } // #nosec G404 G115 -- a quarter of the guesses hit
	srv := &directServer{ep: agentEP}
	stop := srv.birthday(nil, sprayClientHard, net.JoinHostPort("127.0.0.1", strconv.Itoa(base)), tag)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q, err := d.sprayDial(ctx, set, &tls.Config{InsecureSkipVerify: true}, nil) // #nosec G402 -- the test's agent
	stop()
	if err != nil {
		t.Fatal(err)
	}
	lp := q.LocalAddr().(*net.UDPAddr).Port
	if lp < base || lp >= base+k {
		t.Fatalf("connection on port %d, not an auxiliary socket's (%d-%d)", lp, base, base+k-1)
	}
	if n := set.openSockets(); n != 1 {
		t.Fatalf("%d auxiliary sockets open after the return, want the won one", n)
	}
	_ = q.CloseWithError(0, "")
	deadline := time.Now().Add(2 * time.Second)
	for set.openSockets() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := set.openSockets(); n != 0 {
		t.Fatalf("%d auxiliary sockets open after the connection ended, want none", n)
	}
}

// TestBirthdayEasyAgentSpraysOnlyWhenItIsEasy: the agent sprays for a
// hard client only when its own NAT is endpoint independent, and opens
// auxiliary sockets for a hard agent only when it is hard
// (SprayOnlyEasyHard: the client's word is not enough).
func TestBirthdayEasyAgentSpraysOnlyWhenItIsEasy(t *testing.T) {
	rx, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close() //nolint:errcheck
	ep, err := NewDirectEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()                                   //nolint:errcheck
	port := uint16(rx.LocalAddr().(*net.UDPAddr).Port) // #nosec G115 -- a UDP port
	ep.bk.guess = func() uint16 { return port }
	ep.bk.n = 5
	ep.loopback = true // the test's addresses
	var got atomic.Int64
	go func() {
		b := make([]byte, 64)
		for {
			if _, _, err := rx.ReadFrom(b); err != nil {
				return
			}
			got.Add(1)
		}
	}()
	peer := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String()
	tag := []byte("0123456789abcdef")
	for _, edm := range []int32{edmUnknown, edmHard} {
		ep.edm.Store(edm)
		srv := &directServer{ep: ep}
		stop := srv.birthday(nil, sprayClientHard, peer, tag)
		time.Sleep(100 * time.Millisecond) // a spray would be done by now
		stop()
	}
	if g := got.Load(); g != 0 {
		t.Fatalf("%d probes from an agent not known easy", g)
	}
	ep.edm.Store(edmEasy)
	srv := &directServer{ep: ep}
	stop := srv.birthday(nil, sprayClientHard, peer, tag)
	deadline := time.Now().Add(2 * time.Second)
	for got.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	if g := got.Load(); g != 5 {
		t.Fatalf("%d probes from an easy agent, want 5", g)
	}
	srv.birthday(nil, sprayClientHard, peer, tag)() // the same client again: within the bound, none
	time.Sleep(100 * time.Millisecond)
	if g := got.Load(); g != 5 {
		t.Fatalf("%d probes after a second ask within the bound, want 5", g)
	}
}
