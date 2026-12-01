// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgaudit

// A machine's audit log in its directory (nfltr
// docs/decisions/service-access-2026-11-25.md "SA5"): every organisation
// session a process of the machine serves is two lines of LogFile, its
// open and its close, under one file lock for every process of the
// machine, so the machine has one sequence. Both serving identities write
// it: relay org orgmachine.Machine (nfltr's) and client/orgid.Identity
// (the SDK's); relay org orgenrol's keeper ships it to the issuer.
//
// A killed process's sessions are closed by the machine's next process
// (CloseLost), and the file is rotated past what the issuer holds
// (Rotate): spec/AuditLog.tla.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// The files of the log in the machine's directory.
const (
	LogFile   = "sessions.jsonl"  // the lines, 0600
	logLock   = "sessions.lock"   // its writers' lock
	OwnersDir = "sessions.owners" // per process: <id> its open sessions, <id>.lock held for its life
)

// Log is one process's writer of the audit log of the machine directory
// Dir. Each line is signed by Signer's certificate's key, read at the
// write (a renewal signs the next line); Written, when set, is told after
// each line this process wrote. A Log keeps the process's owner file:
// the sessions it opened and has not closed, under a lock it holds for
// its life, so that another process of the machine can tell when it is
// gone (CloseLost). A line or owner file not written is logged; the
// session goes on (a missing line is the machine's only loss: the
// sequence has no gap where nothing was written).
type Log struct {
	Dir     string
	Signer  func() (*x509.Certificate, ed25519.PrivateKey)
	Written func()

	mu      sync.Mutex
	id      string
	open    map[string]bool
	release func() // the owner lock's
	spare   string // an id the owner file lists for no session yet (Reserve), "" none
	refused map[string]refusal
	after   func(time.Duration, func()) // time.AfterFunc; a test's clock
}

// refusal is when a client was last written refused a service, and its
// refusals folded since: the last one's when and why.
type refusal struct {
	at   time.Time
	n    int64
	last time.Time
	why  string
}

// RefusedEvery bounds a client's refused lines: one when it is refused,
// then the refusals within RefusedEvery of it folded into one more line
// when that time is up (Repeats: the ones before its own), so a client
// retrying in a loop writes at most two lines a minute per service, and a
// burst is never silent (spec/AuditLog.tla Fold, Flush, RefusalsTold,
// EveryRefusalTold). A process killed within the time loses only the
// count of its folded refusals, not their first line.
const RefusedEvery = time.Minute

// Refused writes that who was refused service at at, why (a refused
// line: no session, nothing closes it; spec/AuditLog.tla Refuse), or
// folds it within RefusedEvery of who's last refused line for service
// (Fold), to be written when that time is up (Flush). Its caller names
// only a client the organisation certified (relay org orgmachine
// Machine.AuditRefused): forged names would fill the log past the bound.
func (l *Log) Refused(who Who, service, why string, at time.Time) {
	key := who.Name + "\x00" + service
	l.mu.Lock()
	if l.refused == nil {
		l.refused = map[string]refusal{}
	}
	last, seen := l.refused[key]
	if seen && at.Sub(last.at) < RefusedEvery {
		if last.n == 0 {
			after := l.after
			if after == nil {
				after = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
			}
			after(RefusedEvery-at.Sub(last.at), func() { l.flushRefused(who, service, key) })
		}
		last.n++
		last.last, last.why = at, why
		l.refused[key] = last
		l.traceHeld("fold", "")
		l.mu.Unlock()
		return
	}
	for k, r := range l.refused {
		if r.n == 0 && at.Sub(r.at) >= RefusedEvery {
			delete(l.refused, k)
		}
	}
	l.refused[key] = refusal{at: at}
	l.mu.Unlock()
	_ = l.line(Record{Kind: KindRefused, Service: service, Who: who, Opened: at.UTC(), Reason: why, Repeats: last.n}, nil, nil)
}

// flushRefused writes who's refusals folded for service since its line,
// if a later line has not told them: one line, its last refusal's
// (spec/AuditLog.tla Flush).
func (l *Log) flushRefused(who Who, service, key string) {
	l.mu.Lock()
	r := l.refused[key]
	if r.n == 0 {
		l.mu.Unlock()
		return
	}
	delete(l.refused, key)
	l.mu.Unlock()
	_ = l.line(Record{Kind: KindRefused, Service: service, Who: who, Opened: r.last.UTC(), Reason: r.why, Repeats: r.n - 1}, nil, nil)
}

// Audit writes s's open line now (its ID made when empty) and returns the
// writer of its close line; an open line not written is its error, and
// the session must not be served (spec/AuditLog.tla ServedIsDurable,
// FailOpen; mutant serve-after-failed-write).
func (l *Log) Audit(s Session) (end func(End), err error) {
	listed := false
	if s.ID == "" {
		s.ID, listed = l.takeSpare()
	}
	s.Opened = s.Opened.UTC()
	// The owner file lists it before the open line (AuditLog.tla Intent,
	// Admit, OpenLine; mutant open-before-intent): listed ahead (Reserve),
	// or here under the line's hold of the log's lock; it forgets it after
	// the close line (CloseLine, Forget), under one hold.
	before := func() {
		l.add(s.ID)
		l.mu.Lock()
		l.traceHeld("admit", s.ID)
		l.mu.Unlock()
	}
	if listed {
		before = nil
	}
	if err := l.line(s.Open(), before, nil); err != nil {
		return nil, err
	}
	return func(e End) {
		e.Closed = e.Closed.UTC()
		_ = l.line(s.Close(e), nil, func() { l.remove(s.ID) })
	}, nil
}

// line appends r under the log's lock, with before and after (when set)
// run under the same hold; its error is a line not written.
func (l *Log) line(r Record, before, after func()) error {
	cert, key := l.Signer()
	err := withLog(l.Dir, func(f *os.File) error {
		if before != nil {
			before()
		}
		if after != nil {
			defer after()
		}
		seq, err := uint64(0), errors.New("no Ed25519 certificate and key to sign it")
		if cert != nil && key != nil {
			seq, err = appendLine(f, r, cert, key, time.Now())
		}
		switch {
		case err == nil && r.Kind == KindRefused:
			l.traceRefused(seq, r.Repeats+1)
		case err == nil:
			l.trace(r.Kind, r.Session, "", seq)
		case r.Kind == KindOpen:
			l.trace("openfail", r.Session, "", 0) // its intent listed, its open not written (FailOpen)
		}
		return err
	})
	if err != nil {
		slog.Default().Warn("org: a session's audit record was not written", "session", r.Session, "kind", r.Kind, "error", err)
		return err
	}
	if l.Written != nil {
		l.Written()
	}
	return nil
}

// WhoOf is the client as its certificate names it.
func WhoOf(leaf *x509.Certificate) Who {
	w := Who{Name: leaf.Subject.CommonName, Groups: leaf.Subject.OrganizationalUnit}
	if len(leaf.EmailAddresses) == 1 {
		w.Person = leaf.EmailAddresses[0]
	}
	return w
}

// CloseLost closes the sessions of the machine's processes that ended
// without closing them (killed, crashed): an owner file whose lock it can
// take is a gone process's, and under the log's lock each session it lists
// whose open is in the log and whose close is not gets a close line,
// ReasonLost at now, then the owner file goes (spec/AuditLog.tla Recover,
// RecoverDone; mutants recover-live, recover-no-log-check). It returns the
// lines written; relay org orgenrol's keeper runs it every round.
func (l *Log) CloseLost(now time.Time) (int, error) {
	ents, err := os.ReadDir(filepath.Join(l.Dir, OwnersDir))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	l.mu.Lock()
	self := l.id
	l.mu.Unlock()
	n := 0
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".lock")
		if !ok || id == self {
			continue
		}
		k, err := l.closeOwner(id, now)
		if n += k; err != nil {
			return n, err
		}
	}
	return n, nil
}

func (l *Log) closeOwner(id string, now time.Time) (int, error) {
	path := filepath.Join(l.Dir, OwnersDir, id)
	unlock, err := tryLockFile(path + ".lock")
	if errors.Is(err, errLocked) {
		return 0, nil // its process runs
	}
	if err != nil {
		return 0, err
	}
	var ids []string
	if data, err := os.ReadFile(path); err == nil { // #nosec G304 -- the machine's own directory
		_ = json.Unmarshal(data, &ids) // a torn file lists nothing: its sessions stay open, shown so
	}
	cert, key := l.Signer()
	n := 0
	err = withLog(l.Dir, func(f *os.File) error {
		open, _, err := scanOpen(f)
		if err != nil {
			return err
		}
		for _, sid := range ids {
			r, ok := open[sid]
			if !ok {
				continue // closed, or never opened (killed before its open line)
			}
			s := Session{ID: r.Session, Service: r.Service, Who: r.Who, By: r.By, Opened: r.Opened}
			seq, err := appendLine(f, s.Close(End{Closed: now.UTC(), Reason: ReasonLost}), cert, key, now)
			if err != nil {
				return err
			}
			l.trace("lost", sid, id, seq)
			n++
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		l.trace("recovered", "", id, 0)
		return nil
	})
	unlock()
	if err == nil {
		_ = os.Remove(path + ".lock")
	}
	if n > 0 && l.Written != nil {
		l.Written()
	}
	return n, err
}

// Append appends r to dir's audit log, signed by key (cert's), as the
// line after the log's last; a log's first line starts a new log id. A
// torn last line (a crash in its write) is cut first.
func Append(dir string, r Record, cert *x509.Certificate, key ed25519.PrivateKey, now time.Time) error {
	return withLog(dir, func(f *os.File) error { _, err := appendLine(f, r, cert, key, now); return err })
}

// withLog runs fn on dir's audit log under its lock.
func withLog(dir string, fn func(*os.File) error) error {
	unlock, err := lockFile(filepath.Join(dir, logLock))
	if err != nil {
		return err
	}
	defer unlock()
	f, err := os.OpenFile(filepath.Join(dir, LogFile), os.O_RDWR|os.O_CREATE|durableWrites, 0o600) // #nosec G304 -- the machine's own directory
	if err != nil {
		return err
	}
	defer f.Close()
	return fn(f)
}

// Last is dir's audit log's last line, nil when it has none.
func Last(dir string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, LogFile)) // #nosec G304 -- the machine's own directory
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	last, _, err := lastLine(f)
	return last, err
}

// Reserve lists a session id in the owner file now, a spare for the next
// session Audit opens (AuditLog.tla Intent ahead of its session): that
// session's open waits for its open line only, not the owner file's
// fsyncs too (lane CATSPEED; guard BenchmarkAuditOpen,
// TestAuditTakesTheSpare). One spare at a time; a spare no session took
// is a listed id with no open line, which recovery passes (W_IntentOnly).
// A serving agent calls it at its start (agent.AuditReserver); each
// close lists the next spare in the write that forgets its session.
func (l *Log) Reserve() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.spare != "" {
		return
	}
	id := randomHex(8)
	if l.addLocked(id) {
		l.spare = id
	}
}

// takeSpare is the spare id (listed: true) and no spare after, or a fresh
// id the owner file does not list.
func (l *Log) takeSpare() (id string, listed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if id = l.spare; id == "" {
		return randomHex(8), false
	}
	l.spare = ""
	l.traceHeld("admit", id)
	return id, true
}

func (l *Log) add(session string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addLocked(session)
}

// addLocked lists session in the owner file (l.mu held): false when the
// file was not made or written.
func (l *Log) addLocked(session string) bool {
	if l.id == "" {
		id := randomHex(8)
		if err := os.MkdirAll(filepath.Join(l.Dir, OwnersDir), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- the machine's private directory
			slog.Default().Warn("org: the audit's owner file was not made", "error", err)
			return false
		}
		unlock, err := tryLockFile(filepath.Join(l.Dir, OwnersDir, id+".lock"))
		if err != nil {
			slog.Default().Warn("org: the audit's owner file was not made", "error", err)
			return false
		}
		// ponytail: held until the process exits (flock goes with it); a Log has no Close.
		l.id, l.open, l.release = id, map[string]bool{}, l.traceCrash(unlock)
	}
	l.open[session] = true
	if !l.write() {
		return false
	}
	l.traceHeld("intent", session)
	return true
}

func (l *Log) remove(session string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[session] {
		delete(l.open, session)
		// The next session's spare in the same write (Forget, then Intent).
		spare := ""
		if l.spare == "" {
			spare = randomHex(8)
			l.open[spare] = true
		}
		ok := l.write()
		l.traceHeld("forget", session)
		if spare != "" && ok {
			l.spare = spare
			l.traceHeld("intent", spare)
		} else if spare != "" {
			delete(l.open, spare)
		}
	}
}

func (l *Log) write() bool {
	data, _ := json.Marshal(slices.Sorted(maps.Keys(l.open)))
	if err := writeFile(filepath.Join(l.Dir, OwnersDir, l.id), data, 0o600); err != nil {
		slog.Default().Warn("org: the audit's owner file was not written", "error", err)
		return false
	}
	return true
}

// appendLine is Append's under the lock; it returns the line's seq.
func appendLine(f *os.File, r Record, cert *x509.Certificate, key ed25519.PrivateKey, now time.Time) (uint64, error) {
	last, end, err := lastLine(f)
	if err != nil {
		return 0, err
	}
	// A torn last line is cut; a whole log is not touched (a truncate to
	// its own size is still a metadata write to the disk; lane CATOPEN3).
	if fi, err := f.Stat(); err != nil {
		return 0, err
	} else if end < fi.Size() {
		if err := f.Truncate(end); err != nil {
			return 0, err
		}
	}
	s := Signing{Log: randomHex(16), Seq: 1, Machine: cert.Subject.CommonName, Cert: cert, Key: key, At: now}
	// A last line that does not verify (edited) starts a new log: every
	// reader reports it ("new log"), and the machine goes on auditing.
	if lr, err := Parse(last); last != nil && err == nil {
		s.Log, s.Seq, s.Prev = lr.Log, lr.Seq+1, Hash(last)
	}
	line, err := Line(r, s)
	if err != nil {
		return 0, err
	}
	if _, err := f.WriteAt(append(line, '\n'), end); err != nil {
		return 0, err
	}
	traceWrite(s.Seq)
	if durableWrites != 0 {
		return s.Seq, nil // the write returned durable (O_DSYNC)
	}
	return s.Seq, f.Sync()
}

// auditTail bounds the read for the last line: a line is under 2 KiB.
const auditTail = 64 << 10

// lastLine is f's last complete line (nil: none) and where complete lines
// end.
func lastLine(f *os.File) ([]byte, int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	off := max(fi.Size()-auditTail, 0)
	buf := make([]byte, fi.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, 0, err
	}
	i := bytes.LastIndexByte(buf, '\n')
	if i < 0 {
		if off > 0 {
			return nil, 0, errors.New("the audit log's last line is too long")
		}
		return nil, 0, nil
	}
	buf = buf[:i]
	return buf[bytes.LastIndexByte(buf, '\n')+1:], off + int64(i) + 1, nil
}

// scanOpen reads f's complete lines: the sessions opened and not closed,
// their open lines' offsets.
func scanOpen(f *os.File) (map[string]Record, map[string]int64, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	open, at := map[string]Record{}, map[string]int64{}
	var off int64
	for l := range bytes.Lines(data) {
		if !bytes.HasSuffix(l, []byte("\n")) {
			break // a torn last line
		}
		if r, err := Parse(l[:len(l)-1]); err == nil {
			switch r.Kind {
			case KindOpen:
				open[r.Session], at[r.Session] = r, off
			case KindClose:
				delete(open, r.Session)
				delete(at, r.Session)
			}
		}
		off += int64(len(l))
	}
	return open, at, nil
}

// Rotate drops the head of dir's audit log up to acked (the bytes
// of it the issuer acknowledged) once the file is over size bytes,
// keeping the last line (the next chains to it: the log goes on; mutant
// rotate-all) and every line from the first open whose close is not
// written (CloseLost reads it; mutant rotate-drops-open); never past
// acked (mutant rotate-unacked) (spec/AuditLog.tla Rotate: OneLog,
// EveryOpenCloses, NothingLost). It returns the bytes dropped; moved is
// told them first, under the log's lock, so the caller's offsets move
// back before the file is replaced: a crash between ships acknowledged
// lines again (the issuer holds them: no line twice), never skips one.
func Rotate(dir string, acked, size int64, moved func(cut int64) error) (int64, error) {
	var cut int64
	err := withLog(dir, func(f *os.File) error {
		traceShip(dir, f, acked)
		fi, err := f.Stat()
		if err != nil || fi.Size() <= size {
			return err
		}
		last, end, err := lastLine(f)
		if err != nil || last == nil {
			return err
		}
		_, at, err := scanOpen(f)
		if err != nil {
			return err
		}
		cut = min(acked, end-int64(len(last))-1)
		for _, o := range at {
			cut = min(cut, o)
		}
		if cut <= 0 {
			cut = 0
			return nil
		}
		buf := make([]byte, end-cut)
		if _, err := f.ReadAt(buf, cut); err != nil && err != io.EOF {
			return err
		}
		if err := moved(cut); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(dir, LogFile), buf, 0o600); err != nil {
			return err
		}
		traceRotate(dir, buf)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return cut, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
