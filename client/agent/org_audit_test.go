// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"strings"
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
}

func (a *auditOrg) AuditRefused(certs []*x509.Certificate, service string, why error, _ time.Time) {
	a.refused <- certs[0].Subject.CommonName + "/" + service + ": " + why.Error()
}

func (a *auditOrg) Audit(certs []*x509.Certificate, service string, _ []string, _ time.Time) func(orgaudit.End) {
	a.opened <- certs[0].Subject.CommonName + "/" + service
	return func(e orgaudit.End) { a.ended <- e }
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

func (a *blockingAudit) Audit([]*x509.Certificate, string, []string, time.Time) func(orgaudit.End) {
	close(a.called)
	<-a.release
	return func(orgaudit.End) {}
}

// TestOrgSessionOpenLineBesideTheDial: an admitted session's open line is
// written beside its target's dial (the dial does not wait for it), and
// no byte crosses either way before the line is written
// (spec/AuditLog.tla Dial, OpenLine, Serve; ServedIsDurable; lane
// CATSPEED).
func TestOrgSessionOpenLineBesideTheDial(t *testing.T) {
	l, o, cli := orgTunnel(t, "localhost:1")
	a := &blockingAudit{fakeOrg: l.targets.org.(*fakeOrg), called: make(chan struct{}), release: make(chan struct{})}
	s, c := sessionPair(t)
	target, far := net.Pipe()
	t.Cleanup(func() { _ = far.Close() })
	dial := func() net.Conn {
		select {
		case <-a.called:
		case <-time.After(10 * time.Second):
			t.Error("the dial waited for the open line")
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
