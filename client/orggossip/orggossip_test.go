// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orggossip

import (
	"errors"
	"net"
	"testing"
	"time"
)

type fake struct {
	g     Gossip
	lines [][]byte
	took  [][]byte
	iss   []byte
	cp    []byte
	takes int
}

func (f *fake) Gossip() Gossip                      { return f.g }
func (f *fake) GossipLines(string, uint64) [][]byte { return f.lines }
func (f *fake) TakeGossip(l [][]byte, iss, cp []byte) (bool, error) {
	f.takes++
	f.took, f.iss, f.cp = append(f.took, l...), iss, cp
	return len(l) > 0 || iss != nil || cp != nil, nil
}

func run(t *testing.T, client, server *fake, admit func() error) (cerr, serr error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { _, err := ExchangeHeads(b, server, true, admit); done <- err }()
	_, cerr = ExchangeHeads(a, client, false, nil)
	return cerr, <-done
}

// Ends at one head and one CRL of issuers exchange one frame each and take
// nothing; ends that differ swap entries and CRLs of issuers, and the
// server's check after it is the client's answer.
func TestExchangeHeads(t *testing.T) {
	c, s := &fake{g: Gossip{Head: "h", N: 3}}, &fake{g: Gossip{Head: "h", N: 3}}
	if cerr, serr := run(t, c, s, nil); cerr != nil || serr != nil || c.takes+s.takes != 0 {
		t.Fatalf("equal heads: %v %v, takes %d %d", cerr, serr, c.takes, s.takes)
	}
	c = &fake{g: Gossip{Head: "h", N: 3, Issuers: []byte("newer")}}
	if cerr, serr := run(t, c, s, nil); cerr != nil || serr != nil || string(s.iss) != "newer" {
		t.Fatalf("a CRL of issuers only the client holds: %v %v, server took %q", cerr, serr, s.iss)
	}
	c, s = &fake{g: Gossip{Head: "h", N: 3, Checkpoint: []byte("cp")}}, &fake{g: Gossip{Head: "h", N: 3}}
	if cerr, serr := run(t, c, s, nil); cerr != nil || serr != nil || string(s.cp) != "cp" {
		t.Fatalf("a checkpoint only the client holds (lane CHECKPOINT): %v %v, server took %q", cerr, serr, s.cp)
	}
	s = &fake{g: Gossip{Head: "h", N: 3}}
	c = &fake{g: Gossip{Head: "h4", N: 4}, lines: [][]byte{[]byte("e4")}}
	s = &fake{g: Gossip{Head: "h", N: 3}}
	refuse := errors.New("removed")
	cerr, serr := run(t, c, s, func() error { return refuse })
	if !errors.Is(cerr, ErrGossipRefused) || !errors.Is(serr, ErrGossipRefused) || len(s.took) != 1 {
		t.Fatalf("a removal the client carries: client %v, server %v, took %q", cerr, serr, s.took)
	}
}

// vendorFake is a fake that proves its organisation (a client) and takes
// another's (a server).
type vendorFake struct {
	fake
	proof    VendorProof
	tookOrg  string
	tookP    VendorProof
	takeErr  error
	linesAsk int
}

func (f *vendorFake) VendorProof() VendorProof { return f.proof }
func (f *vendorFake) TakeVendor(org string, _ Gossip, p VendorProof) error {
	f.tookOrg, f.tookP = org, p
	return f.takeErr
}
func (f *vendorFake) GossipLines(h string, n uint64) [][]byte {
	f.linesAsk++
	return f.fake.GossipLines(h, n)
}

func pipe(t *testing.T, server func(net.Conn) error, client func(net.Conn) error) (cerr, serr error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { done <- server(b) }()
	cerr = client(a)
	return cerr, <-done
}

// TestCrossOrgExchange (lane VENDORFLOW2): between two organisations the
// client sends its proof and the server none of its log; the server takes
// the proof, then checks the client: its verdict is the client's answer,
// whether the server waited for the proof (ServeVendor) or had admitted
// the client already (ExchangeHeads). A server that takes no other
// organisation refuses; a waiting server sends a client that names its own
// organisation nothing.
func TestCrossOrgExchange(t *testing.T) {
	newPair := func() (*vendorFake, *vendorFake) {
		c := &vendorFake{fake: fake{g: Gossip{Head: "v9", N: 9, Org: "vendor"}, lines: [][]byte{[]byte("vendor-line")}},
			proof: VendorProof{Root: []byte("r"), Entries: [][]byte{[]byte("vendor-line")}}}
		s := &vendorFake{fake: fake{g: Gossip{Head: "c3", N: 3, Org: "customer"}, lines: [][]byte{[]byte("customer-line")}}}
		return c, s
	}
	for _, waiting := range []bool{true, false} {
		c, s := newPair()
		admitted := 0
		admit := func() error { admitted++; return nil }
		serve := func(conn net.Conn) error { _, err := ExchangeHeads(conn, s, true, admit); return err }
		if waiting {
			serve = func(conn net.Conn) error { return ServeVendor(conn, s, admit) }
		}
		cerr, serr := pipe(t, serve, func(conn net.Conn) error { _, err := ExchangeHeads(conn, c, false, nil); return err })
		if cerr != nil || serr != nil || s.tookOrg != "vendor" || string(s.tookP.Root) != "r" || admitted != 1 {
			t.Fatalf("waiting %v: client %v, server %v, took %q, admitted %d", waiting, cerr, serr, s.tookOrg, admitted)
		}
		if s.linesAsk != 0 || c.takes != 0 || s.takes != 0 {
			t.Fatalf("waiting %v: the server's log asked %d times; takes %d, %d", waiting, s.linesAsk, c.takes, s.takes)
		}
		c, s = newPair()
		_, serr = pipe(t, func(conn net.Conn) error {
			return ServeVendor(conn, s, func() error { return errors.New("no grant") })
		}, func(conn net.Conn) error { _, err := ExchangeHeads(conn, c, false, nil); return err })
		if !errors.Is(serr, ErrGossipRefused) {
			t.Fatalf("a refused check: server %v", serr)
		}
		c, s = newPair()
		s.takeErr = errors.New("not wanted")
		cerr, _ = pipe(t, serve, func(conn net.Conn) error { _, err := ExchangeHeads(conn, c, false, nil); return err })
		if !errors.Is(cerr, ErrGossipRefused) || admitted != 1 {
			t.Fatalf("waiting %v: a proof not taken: client %v, admitted %d", waiting, cerr, admitted)
		}
	}
	c := &fake{g: Gossip{Head: "v9", N: 9, Org: "vendor"}}
	s := &fake{g: Gossip{Head: "c3", N: 3, Org: "customer"}, lines: [][]byte{[]byte("customer-line")}}
	cerr, serr := run(t, c, s, func() error { return nil })
	if !errors.Is(cerr, ErrGossipRefused) || !errors.Is(serr, ErrGossipRefused) || len(c.took) != 0 {
		t.Fatalf("a server that takes no organisation: client %v, server %v, took %q", cerr, serr, c.took)
	}
	cv, sv := &vendorFake{fake: fake{g: Gossip{Head: "c1", N: 1, Org: "customer"}}}, &vendorFake{fake: fake{g: Gossip{Head: "c3", N: 3, Org: "customer"}, lines: [][]byte{[]byte("customer-line")}}}
	_, serr = pipe(t, func(conn net.Conn) error {
		err := ServeVendor(conn, sv, func() error { return nil })
		_ = conn.Close() // as the agent does: the session ends
		return err
	}, func(conn net.Conn) error { _, err := ExchangeHeads(conn, cv, false, nil); return err })
	if !errors.Is(serr, ErrNotCrossOrg) || sv.linesAsk != 0 || len(cv.took) != 0 {
		t.Fatalf("a waiting server, a client naming its organisation: %v, lines asked %d, client took %q", serr, sv.linesAsk, cv.took)
	}
}
