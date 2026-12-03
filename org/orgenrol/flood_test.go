// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The session audit beside the issuer's other answers: the incident of
// 2026-12-04, where one machine's audit (a post a line, 10 a minute)
// filled the answers mailbox (500 envelopes an hour) and no enrolment or
// renewal was answered for two days.

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/relay/client/orgaudit"
	"github.com/nfltr/relay/org/orgpki"
)

// answerPosts wraps the relay as the issuer and the keeper see it: it
// counts the audit requests posted and the answers taken by request id,
// and refuses the answer to request refuse while on.
type answerPosts struct {
	Mailbox
	org    string
	audits atomic.Int32
	refuse string
	on     atomic.Bool
	mu     sync.Mutex
	taken  map[string]int
}

func (a *answerPosts) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	switch box {
	case orgpki.EnrolMailbox(a.org):
		if strings.HasPrefix(o.IdempotencyKey, "audit-") {
			a.audits.Add(1)
		}
	case orgpki.AnswersMailbox(a.org):
		if o.IdempotencyKey == a.refuse && a.on.Load() {
			return mailboxclient.Appended{}, &mailboxclient.Error{HTTPStatus: 413, Message: "the payload is too large"}
		}
		a.mu.Lock()
		if a.taken == nil {
			a.taken = map[string]int{}
		}
		a.taken[o.IdempotencyKey]++
		a.mu.Unlock()
	}
	return a.Mailbox.Append(ctx, box, p, o)
}

// TestAuditShipsABurstInOnePost: the lines written within ShipEvery of a
// post go to the issuer together in the next one, not one post a line
// (the code before shipped at every line's wake: 10 sessions, up to 20
// posts).
func TestAuditShipsABurstInOnePost(t *testing.T) {
	f := newFleet(t)
	mb := &answerPosts{Mailbox: f.relay, org: f.org.id}
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		shipAudit(ctx, mb, f.m, hang, 3*time.Second, f.clk.Now, quiet())
	}()
	t.Cleanup(func() { cancel(); <-done })
	local := filepath.Join(f.dir, orgaudit.LogFile)
	// The open line ships at once (nothing was posted for a while), the
	// close line with it or in the post after: one post or two.
	f.session(t, "pg", true)
	shippedWithin(t, f, local, hang)
	first := mb.audits.Load()
	for range 10 { // within the 3 s after that post
		f.session(t, "pg", true)
	}
	shippedWithin(t, f, local, hang)
	if n := mb.audits.Load() - first; n != 1 {
		t.Fatalf("10 sessions within ShipEvery of a post went in %d posts, want 1", n)
	}
	if v := f.audit(t, f.clk.Now()); len(v.Sessions) != 11 || v.Findings != nil {
		t.Fatalf("the issuer holds %d of 11 sessions, findings %q", len(v.Sessions), findings(v))
	}
}

// TestIssuerBacksOffWhileTheAnswersAreFull: while the relay refuses the
// answers (the mailbox full), the issuer posts again after a growing wait
// and logs it once, then answers what waited (the code before read the
// request again at once: 6 posts and WARN lines a second, and the relay's
// rate limit on the issuer itself).
func TestIssuerBacksOffWhileTheAnswersAreFull(t *testing.T) {
	var full atomic.Bool
	var tries atomic.Int32
	logs := &syncBuf{}
	f := newFleetWith(t, func(f *fleet) {
		f.logger = slog.New(slog.NewTextHandler(logs, nil))
		f.relay.fail = func(box string) error {
			if box == orgpki.AnswersMailbox(f.org.id) && full.Load() {
				tries.Add(1)
				return &mailboxclient.Error{HTTPStatus: 429, Reason: mailboxclient.ReasonMailboxFull, Message: "mailbox is full (500 envelopes)"}
			}
			return nil
		}
	})
	full.Store(true)
	tok := f.org.token(t, "web-2", f.clk.Now())
	joined := make(chan error, 1)
	go func() {
		_, err := Join(f.ctx, f.relay, filepath.Join(t.TempDir(), "web-2"), f.org.pins, tok, hang, f.clk.Now)
		joined <- err
	}()
	time.Sleep(time.Second) // the issuer's round is 50 ms: waits of 5 ms doubling to 300 ms
	if n := tries.Load(); n == 0 || n > 20 {
		t.Fatalf("%d posts of the answer in a second of a full mailbox, want 1 to 20", n)
	}
	if n := strings.Count(logs.String(), "answer not posted"); n != 1 {
		t.Fatalf("the failing post logged %d times, want once:\n%s", n, logs.String())
	}
	full.Store(false)
	check(t, <-joined)
	eventually(t, "the recovery logged", func() bool { return strings.Contains(logs.String(), "answers posted again") })
}

// TestIssuerAnswersPastARefusedAnswer: a request whose answer the relay
// refuses does not keep the requests behind it unanswered (the code
// before stopped at it every round, until the relay dropped the request an
// hour later). Those behind are answered once, and acknowledged with it
// once its answer is taken: the cursor still moves through the answered
// prefix only.
func TestIssuerAnswersPastARefusedAnswer(t *testing.T) {
	var mb *answerPosts
	f := newFleetWith(t, func(f *fleet) {
		mb = &answerPosts{org: f.org.id, refuse: "stuck"}
		f.wrap = func(r Mailbox) Mailbox { mb.Mailbox = r; return mb }
	})
	mb.on.Store(true)
	req, err := json.Marshal(orgpki.Request{ID: "stuck", KeyOffer: &orgpki.KeyOffer{}})
	check(t, err)
	_, err = f.relay.Append(f.ctx, orgpki.EnrolMailbox(f.org.id), req, mailboxclient.AppendOptions{})
	check(t, err)
	_, err = Join(f.ctx, f.relay, filepath.Join(t.TempDir(), "web-2"), f.org.pins, f.org.token(t, "web-2", f.clk.Now()), hang, f.clk.Now)
	if err != nil {
		t.Fatalf("a join behind a request whose answer the relay refuses: %v", err)
	}
	queued := func() int {
		f.relay.mu.Lock()
		defer f.relay.mu.Unlock()
		return len(f.relay.boxes[orgpki.EnrolMailbox(f.org.id)])
	}
	time.Sleep(500 * time.Millisecond) // rounds with the refused answer at the head
	if n := queued(); n != 2 {
		t.Fatalf("%d requests unacknowledged behind the refused answer, want both", n)
	}
	mb.on.Store(false)
	eventually(t, "both requests acknowledged and the spool emptied", func() bool {
		left, _ := os.ReadDir(filepath.Join(f.org.dir, spoolDir))
		return queued() == 0 && len(left) == 0
	})
	mb.mu.Lock()
	defer mb.mu.Unlock()
	for id, n := range mb.taken {
		if n != 1 {
			t.Fatalf("the answer to %s was posted %d times, want once", id, n)
		}
	}
}

// TestAuditFloodLeavesJoinAndRenewalAnswered is the incident on a relay
// that holds 500 envelopes a mailbox, each for its TTL: a machine of the
// code before (a post a session) audits 10 sessions a minute for an hour
// of the test's clock, 600 answered posts. A join and a renewal at the
// hour's end are answered within their wait, and the answers mailbox
// holds one audit answer (the code before kept each for answerTTL: the
// mailbox full from the 500th, and nothing answered).
func TestAuditFloodLeavesJoinAndRenewalAnswered(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.relay.max, f.relay.now = 500, f.clk.Now })
	f.clk.Add(16 * time.Hour) // the renewal is due within the hour
	before := serial(f.m)
	for i := range 600 {
		f.session(t, "metrics", true)
		f.clk.Add(6 * time.Second)
		if posted, _, err := shipOnce(f.ctx, f.relay, f.m, false, hang, f.clk.Now); err != nil || !posted {
			t.Fatalf("session %d: posted %v: %v", i+1, posted, err)
		}
	}
	_, err := Join(f.ctx, f.relay, filepath.Join(t.TempDir(), "web-2"), f.org.pins, f.org.token(t, "web-2", f.clk.Now()), hang, f.clk.Now)
	if err != nil {
		t.Fatalf("a join after an hour of audit: %v", err)
	}
	check(t, f.keeper().renew(f.ctx, ""))
	if serial(f.m) == before {
		t.Fatal("the renewal after an hour of audit installed no new certificate")
	}
	f.relay.mu.Lock()
	audits := 0
	for _, e := range f.relay.boxes[orgpki.AnswersMailbox(f.org.id)] {
		var a orgpki.Answer
		if json.Unmarshal(e.Payload, &a) == nil && a.Audit != nil {
			audits++
		}
	}
	f.relay.mu.Unlock()
	if audits != 1 {
		t.Fatalf("the answers mailbox holds %d audit answers after 600 posts of one log, want 1", audits)
	}
	if v := f.audit(t, f.clk.Now()); len(v.Sessions) != 600 || v.Findings != nil {
		t.Fatalf("the issuer holds %d of 600 sessions, findings %q", len(v.Sessions), findings(v))
	}
}
