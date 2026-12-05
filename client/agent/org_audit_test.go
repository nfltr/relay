// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgaudit"
	"github.com/nfltr/relay/proto/pb"
	"github.com/nfltr/relay/proto/wire/dataplane"
)

// auditOrg is a fakeOrg that keeps an audit record (OrgAuditor).
type auditOrg struct {
	*fakeOrg
	opened  chan string
	ended   chan orgaudit.End
	refused chan string
	fail    error // Audit's: the open record not written
}

func (a *auditOrg) AuditRefused(certs []*x509.Certificate, service string, why error, _ time.Time) {
	a.refused <- certs[0].Subject.CommonName + "/" + service + ": " + why.Error()
}

func (a *auditOrg) Audit(certs []*x509.Certificate, service string, _ []string, _ time.Time) (func(orgaudit.End), error) {
	if a.fail != nil {
		return nil, a.fail
	}
	a.opened <- certs[0].Subject.CommonName + "/" + service
	return func(e orgaudit.End) { a.ended <- e }, nil
}

// TestOrgSessionAudited: a session the agent admits is audited at its
// open (the client certificate and the service), and at its end with the
// plaintext bytes each way and why it ended: either side's end, or a
// change that revokes the client.
func TestOrgSessionAudited(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() //nolint:errcheck
			_, _ = io.ReadFull(c, make([]byte, len("hello")))
			_, _ = io.WriteString(c, "world!")
			_, _ = io.Copy(io.Discard, c) // until the client's end, or the revoke's cut
		}()
		l, o, cli := orgTunnel(t, ln.Addr().String())
		a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1)}
		l.targets.org = a
		s, c := sessionPair(t)
		h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
		if err != nil {
			t.Fatal(err)
		}
		go l.accept("", h, s)
		if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
			t.Fatalf("answer %v, %v", a, err)
		}
		tc := orgClient(c, o, cli, "localhost:1")
		if _, err := io.WriteString(tc, "hello"); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(tc, make([]byte, len("world!"))); err != nil {
			t.Fatal(err)
		}
		if got := <-a.opened; got != "cli/localhost:1" {
			t.Fatalf("opened %q", got)
		}
		want := orgaudit.ReasonClosed
		if revoke {
			want = orgaudit.ReasonRevoked
			a.change(cli.Leaf)
		} else {
			_ = tc.CloseWrite()
		}
		select {
		case e := <-a.ended:
			if e.In != 5 || e.Out != 6 || e.Reason != want || e.Path != PathRelayed || e.Closed.IsZero() {
				t.Fatalf("revoke %v: the end %+v, want in 5 out 6 reason %s", revoke, e, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("revoke %v: no audit end", revoke)
		}
		_ = tc.Close()
	}
}

// TestOrgRefusalAudited: a client the organisation refuses is audited
// refused (its certificate, the service and why), and no session opens.
func TestOrgRefusalAudited(t *testing.T) {
	l, o, cli := orgTunnel(t, echoTarget(t))
	a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1), refused: make(chan string, 1)}
	a.allow = []string{"ops"} // cli is in db
	l.targets.org = a
	s, c := sessionPair(t)
	h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
	if err != nil {
		t.Fatal(err)
	}
	go l.accept("", h, s)
	if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
		t.Fatalf("answer %v, %v", a, err)
	}
	tc := orgClient(c, o, cli, "localhost:1")
	defer tc.Close()                   //nolint:errcheck
	_, _ = io.WriteString(tc, "hello") // the handshake: refused
	select {
	case got := <-a.refused:
		if !strings.HasPrefix(got, "cli/localhost:1: no rule lets it use") {
			t.Fatalf("refused %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no refusal audited")
	}
	select {
	case got := <-a.opened:
		t.Fatalf("a refused client's session opened: %q", got)
	default:
	}
}

// blockingAudit is a fakeOrg whose Audit (the open line) returns only at
// release.
type blockingAudit struct {
	*fakeOrg
	called, release chan struct{}
}

func (a *blockingAudit) AuditRefused([]*x509.Certificate, string, error, time.Time) {}

func (a *blockingAudit) Audit([]*x509.Certificate, string, []string, time.Time) (func(orgaudit.End), error) {
	close(a.called)
	<-a.release
	return func(orgaudit.End) {}, nil
}

// TestOrgSessionDialAfterTheOpenLine: an admitted session's target is
// dialled only once its open line is written (finding F1: an exec
// service's program never starts unrecorded), and no byte crosses either
// way before the line is written (spec/AuditLog.tla OpenLine, Dial,
// Serve; ServedIsDurable; lanes CATSPEED, VENDORFLOW2).
func TestOrgSessionDialAfterTheOpenLine(t *testing.T) {
	l, o, cli := orgTunnel(t, "localhost:1")
	a := &blockingAudit{fakeOrg: l.targets.org.(*fakeOrg), called: make(chan struct{}), release: make(chan struct{})}
	s, c := sessionPair(t)
	target, far := net.Pipe()
	t.Cleanup(func() { _ = far.Close() })
	dial := func() net.Conn {
		select {
		case <-a.release:
		default:
			t.Error("the target was dialled before its open line was written")
		}
		return target
	}
	p := sessionPlan{org: a, services: []string{"localhost:1"}, bind: serviceBind{agent: "web", service: "localhost:1"}}
	done := make(chan struct{})
	go func() { defer close(done); serveE2EETCP(s, dial, p, slog.New(slog.DiscardHandler)) }()
	tc := orgClient(c, o, cli, "localhost:1")
	if _, err := io.WriteString(tc, "hello"); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.WriteString(far, "world!") }()
	atClient, atTarget := make(chan string, 1), make(chan string, 1)
	go func() { b := make([]byte, 6); _, _ = io.ReadFull(tc, b); atClient <- string(b) }()
	go func() { b := make([]byte, 5); _, _ = io.ReadFull(far, b); atTarget <- string(b) }()
	<-a.called
	select {
	case got := <-atClient:
		t.Fatalf("the client read %q before the open line was written", got)
	case got := <-atTarget:
		t.Fatalf("the target read %q before the open line was written", got)
	case <-time.After(300 * time.Millisecond):
	}
	close(a.release)
	for _, ch := range []struct {
		got  chan string
		want string
	}{{atClient, "world!"}, {atTarget, "hello"}} {
		select {
		case got := <-ch.got:
			if got != ch.want {
				t.Fatalf("read %q, want %q", got, ch.want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no %q after the open line", ch.want)
		}
	}
	_ = tc.Close()
	_ = far.Close()
	<-done
}

// TestOrgSessionUnrecordedRefused (finding F1, spec/AuditLog.tla
// ServedIsDurable): a session whose open record cannot be written is
// refused at the handshake: the client reads the refusal, the service is
// never dialled and no byte reaches it.
func TestOrgSessionUnrecordedRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	dialled := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		dialled <- struct{}{}
		_ = c.Close()
	}()
	l, o, cli := orgTunnel(t, ln.Addr().String())
	a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1),
		fail: errors.New("disk full")}
	l.targets.org = a
	var logged syncBuffer
	l.logger = slog.New(slog.NewTextHandler(&logged, nil))
	s, c := sessionPair(t)
	h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
	if err != nil {
		t.Fatal(err)
	}
	go l.accept("", h, s)
	if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
		t.Fatalf("answer %v, %v", a, err)
	}
	tc := orgClient(c, o, cli, "localhost:1")
	defer tc.Close() //nolint:errcheck
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(tc, "hello")
	if _, err := tc.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "bad certificate") {
		t.Fatalf("the client read %v, want the handshake's refusal", err)
	}
	select {
	case <-dialled:
		t.Fatal("an unrecorded session dialled the service")
	case <-time.After(200 * time.Millisecond):
	}
	if got := logged.String(); !strings.Contains(got, "session refused: its access record was not written") || !strings.Contains(got, "disk full") {
		t.Fatalf("the serving machine's log: %q", got)
	}
}

// syncBuffer is a bytes.Buffer a logger writes from the session's goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestOrgRelayCutThenRevokeAuditedRevoked: the relay may cut a session
// before this machine takes the change that revokes it (a session from
// another relay account: the relay ends it on the organisation's new
// status, which reaches the machine a moment later; the customer's record
// said "closed"). The end of a session cut in transit
// (no close_notify) is recorded once the change comes, within cutSettle:
// "revoked" when it refuses the client; "closed" when none refuses it
// (cutSettle is TestMain's 1 s).
func TestOrgRelayCutThenRevokeAuditedRevoked(t *testing.T) {
	for _, revoke := range []bool{true, false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() //nolint:errcheck
			_, _ = io.ReadFull(c, make([]byte, len("hello")))
			_, _ = io.WriteString(c, "world!")
			_, _ = io.Copy(io.Discard, c)
		}()
		l, o, cli := orgTunnel(t, ln.Addr().String())
		a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1)}
		l.targets.org = a
		s, c := sessionPair(t)
		h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
		if err != nil {
			t.Fatal(err)
		}
		go l.accept("", h, s)
		if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
			t.Fatalf("answer %v, %v", a, err)
		}
		tc := orgClient(c, o, cli, "localhost:1")
		if _, err := io.WriteString(tc, "hello"); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(tc, make([]byte, len("world!"))); err != nil {
			t.Fatal(err)
		}
		<-a.opened
		cut := time.Now()
		_ = c.Close() // the relay's cut: the transport ends, no close_notify
		want := orgaudit.ReasonClosed
		if revoke {
			want = orgaudit.ReasonRevoked
			time.Sleep(200 * time.Millisecond) // the change comes after the cut
			a.change(cli.Leaf)
		}
		select {
		case e := <-a.ended:
			if e.Reason != want || e.In != 5 || e.Out != 6 || e.Closed.Sub(cut) > 150*time.Millisecond {
				t.Fatalf("revoke %v: the end %+v (%v after the cut), want reason %s, in 5 out 6, closed at the cut", revoke, e, e.Closed.Sub(cut), want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("revoke %v: no audit end", revoke)
		}
	}
}
