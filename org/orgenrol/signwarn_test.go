// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestSignFailedWarnsOncePerRun: a status the issuer cannot sign for
// signWarn is one warning in its log, its recovery one line, and a later
// run warns again.
func TestSignFailedWarnsOncePerRun(t *testing.T) {
	var buf bytes.Buffer
	s := &service{Service: Service{Logger: slog.New(slog.NewTextHandler(&buf, nil))}}
	t0 := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	bad := errors.New("issuer key unavailable")
	warns := func() int { return strings.Count(buf.String(), "level=WARN") }
	for _, d := range []time.Duration{0, time.Minute, 119 * time.Second} {
		s.signFailed(t0.Add(d), bad)
	}
	if warns() != 0 {
		t.Fatalf("warned before %s:\n%s", signWarn, buf.String())
	}
	for _, d := range []time.Duration{2 * time.Minute, 3 * time.Minute, 10 * time.Minute} {
		s.signFailed(t0.Add(d), bad)
	}
	if warns() != 1 || !strings.Contains(buf.String(), "issuer key unavailable") {
		t.Fatalf("want one warning for the run:\n%s", buf.String())
	}
	s.signFailed(t0.Add(11*time.Minute), nil)
	if !strings.Contains(buf.String(), "signs the organisation status again") {
		t.Fatalf("no recovery line:\n%s", buf.String())
	}
	s.signFailed(t0.Add(20*time.Minute), bad)
	s.signFailed(t0.Add(21*time.Minute), bad)
	if warns() != 1 {
		t.Fatalf("a new run warned before %s:\n%s", signWarn, buf.String())
	}
	s.signFailed(t0.Add(22*time.Minute), bad)
	if warns() != 2 {
		t.Fatalf("a new run must warn again:\n%s", buf.String())
	}
}
