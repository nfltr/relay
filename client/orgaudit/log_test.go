// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgaudit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// logs is procs processes' Logs of one machine directory.
func logs(t *testing.T, procs int) []*Log {
	t.Helper()
	m := newMachine(t, "web", 1)
	m.cert.Subject = pkix.Name{CommonName: "web"}
	dir := t.TempDir()
	var ls []*Log
	for range procs {
		ls = append(ls, &Log{Dir: dir, Signer: func() (*x509.Certificate, ed25519.PrivateKey) { return m.cert, m.key }})
	}
	return ls
}

func opened(t *testing.T, l *Log, service string) func(End) {
	t.Helper()
	end, err := l.Audit(Session{Service: service, Who: Who{Name: "ci-1"}, By: "rule group:ops machine:web " + service, Opened: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return end
}

// records is dir's audit log, each line checked against the one before.
func records(t *testing.T, dir string) []Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, LogFile))
	if err != nil {
		t.Fatal(err)
	}
	var rs []Record
	var prev []byte
	for l := range bytes.Lines(data) {
		l = bytes.TrimSuffix(l, []byte("\n"))
		r, err := Parse(l)
		if err != nil {
			t.Fatalf("line %d: %v", len(rs)+1, err)
		}
		if prev != nil && r.Prev != Hash(prev) {
			t.Fatalf("line %d does not chain to the one before", len(rs)+1)
		}
		rs, prev = append(rs, r), l
	}
	return rs
}

func closes(rs []Record, session string) (n int, reason string) {
	for _, r := range rs {
		if r.Kind == KindClose && r.Session == session {
			n, reason = n+1, r.Reason
		}
	}
	return n, reason
}

// A process killed mid-session leaves an open; the machine's next process
// closes it lost, once (spec/AuditLog.tla EveryOpenCloses, AtMostOneClose;
// mutant no-recovery, the code before). A live process's session stays
// open (LiveOpenNotClosed; mutant recover-live).
func TestKilledProcessSessionClosedLost(t *testing.T) {
	ms := logs(t, 3)
	killed, live, next := ms[0], ms[1], ms[2]
	opened(t, killed, "pg")
	opened(t, killed, "ssh")(End{Closed: time.Now(), Reason: ReasonClosed})
	// A serving process's sessions keep its Machine (their ends hold it);
	// held here, or the GC closes its owner lock's file as a kill would.
	defer runtime.KeepAlive(opened(t, live, "web"))
	killed.release() // its process is gone: its owner lock is free
	if n, err := next.CloseLost(time.Now()); err != nil || n != 1 {
		t.Fatalf("CloseLost: %d closes, %v; want 1", n, err)
	}
	rs := records(t, next.Dir)
	if len(rs) != 5 {
		t.Fatalf("%d lines, want 5 (3 opens, 2 closes)", len(rs))
	}
	if n, reason := closes(rs, rs[0].Session); n != 1 || reason != ReasonLost {
		t.Fatalf("the killed process's open session: %d closes (%s), want one lost", n, reason)
	}
	if n, _ := closes(rs, rs[3].Session); n != 0 {
		t.Fatal("the live process's session was closed")
	}
	if n, err := next.CloseLost(time.Now()); err != nil || n != 0 {
		t.Fatalf("CloseLost again: %d closes, %v; want none", n, err)
	}
}

// A process killed between its close line and its owner file's prune
// (W_CloseThenKilled), or between its owner file and its open line
// (W_IntentOnly), gets no close from recovery: the log says what happened
// (mutant recover-no-log-check).
func TestKilledBetweenStepsClosedOnce(t *testing.T) {
	ms := logs(t, 3)
	killed, killedEarly, next := ms[0], ms[1], ms[2]
	opened(t, killed, "pg")
	rs := records(t, killed.Dir)
	s := Session{ID: rs[0].Session, Service: rs[0].Service, Who: rs[0].Who, By: rs[0].By, Opened: rs[0].Opened}
	killed.line(s.Close(End{Closed: time.Now(), Reason: ReasonClosed}), nil, nil) // the close line, not the prune
	killed.release()
	if err := withLog(killedEarly.Dir, func(*os.File) error { killedEarly.add("intent-only"); return nil }); err != nil {
		t.Fatal(err) // the owner file, not the open line
	}
	killedEarly.release()
	if n, err := next.CloseLost(time.Now()); err != nil || n != 0 {
		t.Fatalf("CloseLost: %d closes, %v; want none", n, err)
	}
	if n, _ := closes(records(t, next.Dir), s.ID); n != 1 {
		t.Fatalf("%d closes, want 1", n)
	}
	if left, _ := os.ReadDir(filepath.Join(next.Dir, OwnersDir)); len(left) != 0 {
		t.Fatalf("owner files left: %v", left)
	}
}

// Rotation drops what the issuer acknowledged, never the last line (the
// log goes on: OneLog, mutant rotate-all) or an open without its close
// (EveryOpenCloses, mutant rotate-drops-open), never past acked
// (NothingLost, mutant rotate-unacked).
func TestAuditRotationKeepsTheLog(t *testing.T) {
	m := logs(t, 1)[0]
	dir := m.Dir
	for range 3 {
		opened(t, m, "pg")(End{Closed: time.Now(), Reason: ReasonClosed})
	}
	end := opened(t, m, "ssh") // open: line 7
	opened(t, m, "pg")(End{Closed: time.Now(), Reason: ReasonClosed})
	data, _ := os.ReadFile(filepath.Join(dir, LogFile))
	offsets := []int64{0}
	for l := range bytes.Lines(data) {
		offsets = append(offsets, offsets[len(offsets)-1]+int64(len(l)))
	}
	before := records(t, dir)
	moved := int64(-1)
	cursor := func(cut int64) error { moved = cut; return nil }
	if cut, err := Rotate(dir, offsets[2], int64(len(data))+1, cursor); err != nil || cut != 0 {
		t.Fatalf("under the size: cut %d, %v", cut, err)
	}
	if cut, err := Rotate(dir, offsets[2], 1, cursor); err != nil || cut != offsets[2] || moved != cut {
		t.Fatalf("acked 2 lines: cut %d (cursor told %d), %v; want %d", cut, moved, err, offsets[2])
	}
	if cut, err := Rotate(dir, int64(len(data)), 1, cursor); err != nil || cut != offsets[6]-offsets[2] {
		t.Fatalf("all acked: cut %d, %v; want up to the open session (%d)", cut, err, offsets[6]-offsets[2])
	}
	end(End{Closed: time.Now(), Reason: ReasonClosed})
	data, _ = os.ReadFile(filepath.Join(dir, LogFile))
	last := int64(len(data)) - int64(len(bytes.TrimSuffix(data, []byte("\n")))-bytes.LastIndexByte(bytes.TrimSuffix(data, []byte("\n")), '\n'))
	if cut, err := Rotate(dir, int64(len(data)), 1, cursor); err != nil || cut != last {
		t.Fatalf("all acked and closed: cut %d, %v; want all but the last line (%d)", cut, err, last)
	}
	opened(t, m, "pg")
	rs := records(t, dir)
	if len(rs) != 2 || rs[0].Seq != uint64(len(before)+1) || rs[1].Seq != rs[0].Seq+1 || rs[1].Log != before[0].Log {
		t.Fatalf("after rotation: %d lines, seq %d.., log kept %v", len(rs), rs[0].Seq, rs[1].Log == before[0].Log)
	}
}

// A refused client is one line, no session's (spec/AuditLog.tla Refuse,
// OpenIsAdmitted; mutant refused-as-open): its retries within
// RefusedEvery are counted in its next line, not written; recovery closes
// nothing for it and rotation passes it; the line chains and verifies.
func TestRefusedClientOneLineAMinute(t *testing.T) {
	ms := logs(t, 2)
	m, next := ms[0], ms[1]
	bob := Who{Name: "bob-1", Person: "bob@example.com", Groups: []string{"staff"}}
	at := time.Now()
	for i := range 5 {
		m.Refused(bob, "pg", "no access rule lets bob-1 use db-1/pg", at.Add(time.Duration(i)*time.Second))
	}
	m.Refused(Who{Name: "eve-1"}, "pg", "eve-1 is revoked", at)
	m.Refused(bob, "pg", "no access rule lets bob-1 use db-1/pg", at.Add(RefusedEvery))
	rs := records(t, m.Dir)
	if len(rs) != 3 {
		t.Fatalf("%d lines, want 3 (bob's first, eve's, bob's after a minute)", len(rs))
	}
	if r := rs[0]; r.Kind != KindRefused || r.Who.Person != "bob@example.com" || r.Service != "pg" || r.Reason == "" || r.Repeats != 0 || !r.Opened.Equal(at.UTC()) {
		t.Fatalf("bob's first refusal: %+v", r)
	}
	if r := rs[2]; r.Kind != KindRefused || r.Who.Name != "bob-1" || r.Repeats != 4 {
		t.Fatalf("bob's refusal after a minute: %+v, want the 4 between counted", r)
	}
	if n, err := next.CloseLost(time.Now()); err != nil || n != 0 {
		t.Fatalf("CloseLost: %d closes, %v; want none (a refusal opens nothing)", n, err)
	}
	data, _ := os.ReadFile(filepath.Join(m.Dir, LogFile))
	if cut, err := Rotate(m.Dir, int64(len(data)), 1, func(int64) error { return nil }); err != nil || cut == 0 {
		t.Fatalf("rotation stopped at a refusal: cut %d, %v", cut, err)
	}
}

// TestRefusalBurstEachTold (lane REFUSALREC, spec/AuditLog.tla Fold,
// Flush, RefusalsTold, EveryRefusalTold; mutants refused-dropped,
// refused-count-waits-next, refused-dedup-by-peer): refusals at once
// against one machine, each client and service its own line with its
// reason; a client's burst within RefusedEvery folded and, when that time
// is up, one more line telling the rest, though the client never comes
// back. Lines plus their Repeats are every refusal.
func TestRefusalBurstEachTold(t *testing.T) {
	m := logs(t, 1)[0]
	var mu sync.Mutex
	var due []func()
	m.after = func(_ time.Duration, f func()) { mu.Lock(); due = append(due, f); mu.Unlock() }
	type ref struct {
		who     Who
		service string
		why     string
	}
	each := []ref{
		{Who{Name: "bob-1"}, "pg", "db-1 serves no pg"},
		{Who{Name: "bob-1"}, "ssh", "no access rule lets bob-1 use db-1/ssh"},
		{Who{Name: "carol-1"}, "ssh", "no access rule lets carol-1 use db-1/ssh"},
		{Who{Name: "eve-1"}, "ssh", "eve-1 is revoked"},
	}
	const burst = 10
	at := time.Now()
	var wg sync.WaitGroup
	for _, r := range each {
		wg.Go(func() { m.Refused(r.who, r.service, r.why, at) })
	}
	for i := range burst {
		wg.Go(func() {
			m.Refused(Who{Name: "dave-1"}, "ssh", "no access rule lets dave-1 use db-1/ssh", at.Add(time.Duration(i)*time.Millisecond))
		})
	}
	wg.Wait()
	rs := records(t, m.Dir)
	for _, r := range each {
		n := 0
		for _, l := range rs {
			if l.Kind == KindRefused && l.Who.Name == r.who.Name && l.Service == r.service && l.Reason == r.why {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s refused %s (%s): %d lines, want 1", r.who.Name, r.service, r.why, n)
		}
	}
	if len(rs) != len(each)+1 {
		t.Fatalf("%d lines at once, want %d: each client's and dave's first", len(rs), len(each)+1)
	}
	mu.Lock()
	fs := due
	mu.Unlock()
	for _, f := range fs { // RefusedEvery later; dave never came back
		f()
	}
	rs = records(t, m.Dir)
	told := int64(0)
	for _, l := range rs {
		told += 1 + l.Repeats
	}
	if want := int64(len(each) + burst); told != want || len(rs) != len(each)+2 {
		t.Fatalf("%d lines telling %d refusals, want %d lines telling %d", len(rs), told, len(each)+2, want)
	}
	if l := rs[len(rs)-1]; l.Who.Name != "dave-1" || l.Repeats != burst-2 || l.Reason == "" {
		t.Fatalf("dave's burst: %+v, want its last refusal and %d more", l, burst-2)
	}
}

// TestAuditOpenNotWrittenIsError (finding F1, spec/AuditLog.tla FailOpen):
// an open line the log cannot write (no key to sign it; a file it cannot
// open) is Audit's error and no end, and the log holds no open line.
func TestAuditOpenNotWrittenIsError(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(l *Log)
	}{
		{"no key", func(l *Log) {
			l.Signer = func() (*x509.Certificate, ed25519.PrivateKey) { return nil, nil }
		}},
		{"file read-only", func(l *Log) {
			if err := os.WriteFile(filepath.Join(l.Dir, LogFile), nil, 0o400); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		l := logs(t, 1)[0]
		tc.fail(l)
		end, err := l.Audit(Session{Service: "pg", Who: Who{Name: "ci-1"}, Opened: time.Now()})
		if err == nil || end != nil {
			t.Fatalf("%s: Audit %v, want its error and no end", tc.name, err)
		}
		if data, _ := os.ReadFile(filepath.Join(l.Dir, LogFile)); len(data) != 0 {
			t.Fatalf("%s: the log holds %q", tc.name, data)
		}
	}
}

// TestTornLineCutBeforeTheNext: a line torn by a crash in its write is cut
// before the next line is written, so the log stays whole lines that
// chain (appendLine; lane CATOPEN3 cut only a torn tail, mutant
// torn-line-kept).
func TestTornLineCutBeforeTheNext(t *testing.T) {
	l := logs(t, 1)[0]
	end := opened(t, l, "pg")
	f, err := os.OpenFile(filepath.Join(l.Dir, LogFile), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	// longer than the next line: written over, it would leave a tail
	if _, err := f.WriteString(`{"v":1,"kind":"open","session":"` + strings.Repeat("x", 8<<10)); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	end(End{Closed: time.Now()})
	if rs := records(t, l.Dir); len(rs) != 2 || rs[1].Kind != KindClose {
		t.Fatalf("log after a torn line: %+v", rs)
	}
}
