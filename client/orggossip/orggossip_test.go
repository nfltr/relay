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
