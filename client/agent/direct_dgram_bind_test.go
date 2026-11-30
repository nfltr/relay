// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/relay/client/dgram"
	"github.com/nfltr/relay/proto/wire/agentservices"
)

// TestDatagramDirectOnlyOnceTheAgentAttached (spec/DatagramAssoc.tla
// BindA, BindC, NoLostOnMove; mutant client-binds-first): while the agent
// has not attached the client's direct stream, the client sends no
// datagram direct and has not heard the agent's token (it is sent after
// the attach), so its first direct datagram after the move reaches the
// target. The agent's token went before its attach: the client went
// direct first and that datagram was dropped (relay 0424e437 under load,
// 4 of 300 runs: echo of "direct-0": i/o timeout).
func TestDatagramDirectOnlyOnceTheAgentAttached(t *testing.T) {
	target := newUDPEcho(t)
	r := newDirectRigOf(t, DirectOn, agentservices.UDP, target.pc.LocalAddr().String())
	ds, tc := r.handshake(t)
	cl := dgram.NewClient(tc, dgram.Config{})
	defer cl.Close() //nolint:errcheck
	cl.SetDirect(ds.Datagrams())
	f, err := cl.Dial(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, f, "relayed-0")

	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var log []string // what the failure dump prints, each with its time
	note := func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		log = append(log, time.Now().Format("15:04:05.000000")+" "+fmt.Sprintf(format, a...))
	}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		t.Logf("dump: %d events (the agent's token is computed just before its attach is held, sent once the attach succeeds; the client uses it at its direct event):\n\t%s", len(log), strings.Join(log, "\n\t"))
		t.Logf("dump: the client's session: epoch %d, path %s, done %v", ds.c.Epoch(), ds.c.Path(), isDone(ds.c.Done()))
		for _, s := range directSessionStates(r.l.targets.services.direct) {
			t.Logf("dump: the agent's session: %s", s)
		}
	})
	hook := func() {
		note("agent: OPEN read, its token computed, attach held")
		close(entered)
		<-release
		note("agent: attach released")
	}
	r.l.targets.services.direct.beforeAttach.Store(&hook)
	events := make(chan PathEvent, 16)
	sink := pathSink(events)
	if err := ds.Run(tc.ConnectionState(), "web", "web", r.svc, DirectOn, func(e PathEvent) { note("client: path event %+v", e); sink(e) }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered: // the client moved: its OPEN is read, the attach held
	case <-time.After(10 * time.Second):
		t.Fatal("the agent never took the client's direct stream")
	}
	if err := ds.Datagrams().SendDatagram([]byte("early")); !errors.Is(err, dgram.ErrNotDirect) {
		close(release)
		t.Fatalf("a datagram sent direct before the agent attached: %v", err)
	}
	select {
	case e := <-events:
		close(release)
		t.Fatalf("the client went %s before the agent attached", e.Path)
	case <-time.After(time.Second): // the absence: what the old order failed at once
	}
	close(release)
	waitPath(t, events, PathDirect)
	roundTrip(t, f, "direct-0")
	if n := target.got("direct-0"); n != 1 {
		t.Fatalf("the target got the first direct datagram %d times", n)
	}
}

// TestDatagramAgentDirectOnceItHeardTheClient (spec/DatagramAssoc.tla
// ReplyA, aheard; mutant agent-sends-unheard): the agent sends a reply
// direct only once it took a client's frame on its current stream (the
// client then checked the agent's token, so it takes the reply); before,
// and after a frame under another stream's tag, the reply goes on the
// stream.
func TestDatagramAgentDirectOnceItHeardTheClient(t *testing.T) {
	u := newDGUnit(t)
	id := u.flow(t)
	if err := u.sd.SendDatagram([]byte("reply")); !errors.Is(err, dgram.ErrNotDirect) {
		t.Fatalf("the agent sent direct before it heard the client there: %v", err)
	}
	u.send(t, 1, id, "other tag")
	u.send(t, 0, id, "own tag")
	if !u.reaches("own tag", 5*time.Second) {
		t.Fatal("the client's direct frame did not reach the target")
	}
	if err := u.sd.SendDatagram([]byte("reply")); err != nil {
		t.Fatalf("the agent did not go direct once it heard the client: %v", err)
	}
}

// TestDatagramTargetEndsCleanlyAtTheClientsEnd: the client's end of a udp
// service's session (its END) ends the association, and the session ends
// clean, not reset. The target's end was closed whole (a pipe has no half
// close), so the direction from it read its own closed pipe, a failure:
// the session was reset and the agent's directSession lingered aborted
// until its detach bound (leakcheck: 41-64 registerSession goroutines per
// 300 runs of TestDatagramDirectMovesAndFallsBack).
func TestDatagramTargetEndsCleanlyAtTheClientsEnd(t *testing.T) {
	echo := newUDPEcho(t)
	target, _, err := dialDatagram(t.Context(), echo.pc.LocalAddr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() //nolint:errcheck
	session, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	joined := make(chan error, 1)
	go func() { joined <- peerlink.Join(session, target) }()
	_ = client.(*net.TCPConn).CloseWrite()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(client); err != nil {
		t.Fatalf("the session ended with %v, want a clean end", err)
	}
	if err := <-joined; err != nil {
		t.Fatalf("join: %v", err)
	}
}

// directSessionStates is each of d's sessions' state for a failure dump:
// its path, whether it ended, and who reset it: this end (abort, at
// resetAt), else, if done, the client's ABORT or the session's own
// close; and its last refused attach.
func directSessionStates(d *directServer) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for s := range d.sessions {
		by := "nobody"
		switch at := s.resetAt.Load(); {
		case at != nil:
			by = "the agent (its stop, a refusal or its target's reset) at " + at.Format("15:04:05.000000")
		case isDone(s.c.Done()):
			by = "not the agent's abort: the client's ABORT, or the session's own close or reset"
		}
		refused := "none"
		if r := s.refusedBy.Load(); r != nil {
			refused = *r
		}
		out = append(out, fmt.Sprintf("epoch %d, path %s, done %v, ended %v, reset by %s; last refused attach: %s",
			s.c.Epoch(), s.c.Path(), isDone(s.c.Done()), s.ended.Load(), by, refused))
	}
	return out
}

func isDone(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// orderConn records what was written on it, in order.
type orderConn struct {
	net.Conn
	log *[]string
}

func (c orderConn) Write(p []byte) (int, error) {
	*c.log = append(*c.log, string(p))
	return len(p), nil
}

// TestFirstWriteRecordsBeforeTheTokenLeaves: the agent's BindA is recorded
// as its token leaves, ahead of the path layer's first frame (written by
// pathswitch's writer as soon as Attach starts it), not after Attach
// returns: the client checks the token and records BindC at once, and
// spec-dgtraces rejected BindC before BindA (1 of about 1500 runs of
// TestDatagramDirectOnlyOnceTheAgentAttached under load).
func TestFirstWriteRecordsBeforeTheTokenLeaves(t *testing.T) {
	var log []string
	ps := pathStream{Conn: orderConn{log: &log}, first: &firstWrite{b: []byte("token")}}
	ps.first.sending = func() { log = append(log, "BindA") }
	_, _ = ps.Write([]byte("RESUME"))
	_ = ps.first.send(ps.Conn) // acceptDirect's own send after Attach: nothing more
	if got := strings.Join(log, " "); got != "BindA token RESUME" {
		t.Fatalf("order %q, want BindA token RESUME", got)
	}
}
