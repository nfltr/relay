// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build relaytrace

package tlsend

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestTraceTakeBeforeAck (lane TRACEEND): link acknowledges Y's take of
// the end (ENDACK) inside the Read that takes it, so a Y slow to log EOF
// after that Read let X log End first: correct code's trace in the order
// of mutant reject-tlsend-ack-on-receipt (about 1 in 60, lane FILLGATE2).
// traceTakeDelay widens that window; EOF must still come before End.
func TestTraceTakeBeforeAck(t *testing.T) {
	dir := os.Getenv("RELAYTRACE") // spec-tetraces': TLC checks this trace too
	if dir == "" {
		dir = t.TempDir()
		t.Setenv("RELAYTRACE", dir)
	}
	before, _ := filepath.Glob(filepath.Join(dir, "tlsend-*.ndjson"))
	traceTakeDelay = 200 * time.Millisecond
	t.Cleanup(func() { traceTakeDelay = 0 })
	x, y := sessionPair(t)
	xEnd := make(chan error, 1)
	go func() { xEnd <- x.CloseWriteSync() }()
	if b, err := io.ReadAll(y); err != nil || len(b) != 0 {
		t.Fatalf("Y read %q, %v; want the close_notify's EOF", b, err)
	}
	if err := within(t, xEnd, "X's end"); err != nil {
		t.Fatalf("X's end: %v", err)
	}
	if err := y.Close(); err != nil {
		t.Fatalf("Y's Close: %v", err)
	}
	_ = x.Close()
	all, _ := filepath.Glob(filepath.Join(dir, "tlsend-*.ndjson"))
	m := slices.DeleteFunc(all, func(f string) bool { return slices.Contains(before, f) })
	if len(m) != 1 {
		t.Fatalf("new trace files %v, want one", m)
	}
	b, err := os.ReadFile(m[0])
	if err != nil {
		t.Fatal(err)
	}
	var evs []string
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		var e struct{ Ev string }
		if err := json.Unmarshal(l, &e); err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e.Ev)
	}
	eof, end := -1, -1
	for i, e := range evs {
		switch e {
		case "EOF":
			eof = i
		case "End":
			end = i
		}
	}
	if eof < 0 || end < 0 || eof > end {
		t.Fatalf("trace %v: want Y's EOF before X's End (the ENDACK follows the take)", evs)
	}
}
