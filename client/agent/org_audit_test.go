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
