// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"

	"github.com/nfltr/relay/client/capaddr"
	"github.com/nfltr/relay/client/nf1"
	"github.com/nfltr/relay/proto/pb"
	"github.com/nfltr/relay/proto/wire/agentservices"
)

// TestNF1ServiceDeclaresAndServes: a service under a capability address
// declares its rendezvous id, takes E2EE sessions only, and serves them
// through the listener's handshake to its target (nfltr
// docs/decisions/nf1-rendezvous-2026-11-13.md).
func TestNF1ServiceDeclaresAndServes(t *testing.T) {
	l, _, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	target := echoServer(t)
	table, err := NewServiceTable([]Service{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Target: target, NF1: l}})
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := agentservices.FindNF1(table.decls, l.Address().RID); !ok || d.Name != "clip" {
		t.Fatalf("decls %v lack the rid", table.decls)
	}
	targets := sessionTargets{services: table}
	if _, err := planOpen(&pb.TCPData{TargetAddr: "clip"}, targets, nil); err == nil {
		t.Fatal("a plain session to an nf1 service was planned")
	}
	p, err := planOpen(&pb.TCPData{TargetAddr: "clip", E2Ee: true, Answer: true}, targets, nil)
	if err != nil || p.kind != sessionNF1 || p.nf1 != l {
		t.Fatalf("plan = %+v, %v", p, err)
	}
	tc, err := net.Dial("tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	c, s := net.Pipe()
	go serveNF1(t.Context(), s, func() net.Conn { return tc }, p, slog.New(slog.DiscardHandler))
	conn, err := nf1.Handshake(t.Context(), c, l.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.(*tls.Conn).NetConn().Close() //nolint:errcheck
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "hi" {
		t.Fatalf("echo %q, %v", b, err)
	}
	// A client that cannot prove the address (it holds another) is refused
	// before the target is dialled (lane REVOKEMSG).
	other, _, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	c2, s2 := net.Pipe()
	var dialled atomic.Bool
	served := make(chan struct{})
	go func() {
		defer close(served)
		serveNF1(t.Context(), s2, func() net.Conn { dialled.Store(true); return nil }, p, slog.New(slog.DiscardHandler))
	}()
	if _, err := nf1.Handshake(t.Context(), c2, other.Address()); err == nil {
		t.Fatal("a client of another address was admitted")
	}
	_ = c2.Close()
	<-served
	if dialled.Load() {
		t.Fatal("a refused nf1 session dialled the target")
	}
	for _, bad := range []Service{
		{Name: "a", Kind: agentservices.TCP, E2EE: agentservices.E2EEOff, Target: target, NF1: l},
		{Name: "a", Kind: agentservices.TCP, Target: target, NF1: l},
		{Name: "a", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Target: target, NF1: l, Group: "db"},
	} {
		if _, err := NewServiceTable([]Service{bad}); err == nil {
			t.Errorf("NewServiceTable(%+v) accepted", bad)
		}
	}
}

// TestNF1ServiceRegistrations: each capability address is declared with
// its registration proof, which the relay's check accepts for its rid and
// relay, a udp service's as a tcp one's; an address whose rid is not bound
// to its key (minted before NF1RISKS) has none (nfltr
// docs/decisions/nf1-risks-2026-11-14.md, nf1-udp-2026-11-14.md).
func TestNF1ServiceRegistrations(t *testing.T) {
	l, key, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	lu, _, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	old := l.Address()
	old.RID[0] ^= 1 // a random rid, as before NF1RISKS
	unbound, err := nf1.NewListener(old, key)
	if err != nil || unbound.RegistrationProof() != nil {
		t.Fatalf("an unbound address: proof %x, %v", unbound.RegistrationProof(), err)
	}
	target := echoServer(t)
	table, err := NewServiceTable([]Service{
		{Name: "a", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Target: target, NF1: l},
		{Name: "b", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Target: target, NF1: unbound},
		{Name: "c", Kind: agentservices.TCP, Target: target},
		{Name: "a", Kind: agentservices.UDP, E2EE: agentservices.E2EEOn, Target: "127.0.0.1:53", NF1: lu},
	})
	if err != nil {
		t.Fatal(err)
	}
	regs, err := agentservices.ParseReg(table.Registrations())
	if err != nil || len(regs) != 2 {
		t.Fatalf("registrations %v, %v: want two, for a's tcp and udp services", regs, err)
	}
	if err := capaddr.CheckRegistration("relay.example", l.Address().RID, regs[l.Address().RID]); err != nil {
		t.Fatalf("a's proof: %v", err)
	}
	if err := capaddr.CheckRegistration("relay.example", lu.Address().RID, regs[lu.Address().RID]); err != nil {
		t.Fatalf("a's udp proof: %v", err)
	}
}

// fakeBrowser stands in for client/p2p's BrowserDirect: it admits the
// control session and serves it as if it were a data channel's stream.
type fakeBrowser struct{}

func (fakeBrowser) ServeBrowser(ctx context.Context, ctl net.Conn, l *nf1.Listener, serve func(context.Context, net.Conn)) {
	tc, err := l.Admit(ctx, ctl)
	if err != nil {
		_ = ctl.Close()
		return
	}
	serve(ctx, tc)
}

// TestNF1BrowserDirectService: a service with a browser direct path says
// so in its signed hints, hands a session marked for it to its
// BrowserDirect, whose streams reach the target; an unmarked session is
// served as before, a direct-path mark without direct paths is closed
// (nfltr docs/decisions/browser-peer-2026-11-16.md, lane BP3).
func TestNF1BrowserDirectService(t *testing.T) {
	l, _, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	target := echoServer(t)
	table, err := NewServiceTable([]Service{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Target: target, NF1: l, BrowserDirect: fakeBrowser{}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := planOpen(&pb.TCPData{TargetAddr: "clip", E2Ee: true, Answer: true}, sessionTargets{services: table}, nil)
	if err != nil || p.kind != sessionNF1Direct || p.browser == nil || p.direct != nil {
		t.Fatalf("plan = %+v, %v", p, err)
	}
	open := func(mark byte) net.Conn {
		c, s := net.Pipe()
		go serveNF1Direct(t.Context(), s, p, slog.New(slog.DiscardHandler))
		hints, err := nf1.ReadAnswer(c, l.Address())
		if err != nil || !nf1.TakesBrowser(hints) {
			t.Fatalf("answer hints %q, %v: want %q", hints, err, nf1.HintBrowser)
		}
		if mark != 0 {
			if _, err := c.Write([]byte{mark}); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}
	for _, mark := range []byte{nf1MarkBrowser, 0} {
		c := open(mark)
		tc, err := nf1.ClientTLS(t.Context(), c, l.Address())
		if err != nil {
			t.Fatalf("mark %q: %v", mark, err)
		}
		if _, err := tc.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 2)
		if _, err := io.ReadFull(tc, b); err != nil || string(b) != "hi" {
			t.Fatalf("mark %q: echo %q, %v", mark, b, err)
		}
		_ = c.Close()
	}
	c := open(nf1MarkControl)
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a direct-path control mark was served without direct paths")
	}
	for _, bad := range []Service{
		{Name: "a", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Target: target, BrowserDirect: fakeBrowser{}},
		{Name: "a", Kind: agentservices.UDP, E2EE: agentservices.E2EEOn, Target: target, NF1: l, BrowserDirect: fakeBrowser{}},
	} {
		if _, err := NewServiceTable([]Service{bad}); err == nil {
			t.Errorf("NewServiceTable(%+v) accepted", bad)
		}
	}
}
