// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgaudit

import (
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func benchLog(t testing.TB) *Log {
	m := newMachine(t, "web", 1)
	m.cert.Subject = pkix.Name{CommonName: "web"}
	return &Log{Dir: t.TempDir(), Signer: func() (*x509.Certificate, ed25519.PrivateKey) { return m.cert, m.key }}
}

// BenchmarkAuditOpen is one session's open on the serving machine's log,
// what an organisation session's first byte waits for (lane CATSPEED):
// spare, the owner file listed its id ahead (Reserve, then each close);
// listed, its id listed at the open (the code before: three fsyncs).
func BenchmarkAuditOpen(b *testing.B) {
	for _, spare := range []bool{true, false} {
		name := "listed"
		if spare {
			name = "spare"
		}
		b.Run(name, func(b *testing.B) {
			l := benchLog(b)
			l.Reserve()
			for b.Loop() {
				s := Session{Service: "s", Who: Who{Name: "ci-1"}, Opened: time.Now()}
				if !spare {
					s.ID = "x" + randomHex(4)
				}
				end, err := l.Audit(s)
				if err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				end(End{Closed: time.Now()})
				b.StartTimer()
			}
		})
	}
}

// ownerLists is the ids p's owner file lists.
func ownerLists(t *testing.T, l *Log) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(l.Dir, OwnersDir, l.id))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := json.Unmarshal(data, &ids); err != nil {
		t.Fatal(err)
	}
	return ids
}

// TestAuditTakesTheSpare: a session opened after Reserve takes the listed
// id, so its open writes no owner file; its close lists the next spare in
// the write that forgets it (spec/AuditLog.tla Intent, Admit; lane
// CATSPEED).
func TestAuditTakesTheSpare(t *testing.T) {
	l := benchLog(t)
	l.Reserve()
	spare := l.spare
	if spare == "" || !slices.Equal(ownerLists(t, l), []string{spare}) {
		t.Fatalf("Reserve listed %v, spare %q", ownerLists(t, l), spare)
	}
	owner := filepath.Join(l.Dir, OwnersDir, l.id)
	before, _ := os.Stat(owner)
	end := opened(t, l, "s")
	after, _ := os.Stat(owner)
	if !os.SameFile(before, after) {
		t.Fatal("the open rewrote the owner file: its id was listed already")
	}
	rs := records(t, l.Dir)
	if len(rs) != 1 || rs[0].Session != spare || rs[0].Kind != KindOpen {
		t.Fatalf("open lines %+v, want one of session %s", rs, spare)
	}
	if l.spare != "" {
		t.Fatal("the spare stays after a session took it")
	}
	end(End{Closed: time.Now()})
	if next := ownerLists(t, l); len(next) != 1 || next[0] == spare || next[0] != l.spare {
		t.Fatalf("after the close the owner file lists %v (spare %q): want the next spare only", next, l.spare)
	}
	if n, err := l.CloseLost(time.Now()); err != nil || n != 0 {
		t.Fatalf("CloseLost: %d, %v", n, err)
	}
}
