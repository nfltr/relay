// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/relay/client/orglog"
)

// boxes is a relay's mailboxes by name, each holding its newest message.
type boxes struct {
	mu    sync.Mutex
	m     map[string]mailboxclient.Envelope
	pulls map[string]int
}

func (b *boxes) put(name string, p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[name] = mailboxclient.Envelope{Seq: b.m[name].Seq + 1, Payload: p}
}

func (b *boxes) Pull(ctx context.Context, name string, after uint64, _ int, wait time.Duration) ([]mailboxclient.Envelope, string, error) {
	b.mu.Lock()
	e, ok := b.m[name]
	b.pulls[name]++
	b.mu.Unlock()
	if ok && e.Seq > after {
		return []mailboxclient.Envelope{e}, "owner", nil
	}
	select {
	case <-ctx.Done():
		return nil, "", ctx.Err()
	case <-time.After(min(wait, 20*time.Millisecond)):
		return nil, "owner", nil
	}
}

// carolsGrant: web admits bob on a direct grant carol (an approver of
// machine:web/pg) signed, request r-1; chain is bob's session's.
func carolsGrant(t *testing.T) (f *gossipFleet, chain []*x509.Certificate, carol *x509.Certificate, carolKey ed25519.PrivateKey, carolID string) {
	t.Helper()
	f = newGossipFleet(t)
	f.o.allow(t, f.web)
	carol, carolKey = f.o.person(t, "carol-1", "carol@acme.com", "ci")
	f.l.add(carol)
	f.l.approvers("pg", "machine:web", "carol@acme.com")
	for _, n := range []string{"web", "ana", "bob"} {
		f.l.write(f.dir(n))
	}
	for _, m := range []*Identity{f.web, f.ana, f.bob} {
		_, err := m.TakeGossip(f.l.lines(), nil, nil)
		check(t, err)
	}
	now := time.Now()
	key, err := orglog.KeyID(f.bobCert.PublicKey)
	check(t, err)
	req := mustJSON(t, GrantAct{OrgID: f.o.orgID, Act: GrantRequestAct, ID: "r-1", Where: "machine:web", Service: "pg", ForS: 7200, NotAfter: now.Add(time.Hour)})
	body := mustJSON(t, GrantAct{OrgID: f.o.orgID, Act: GrantApproveAct, ID: "r-1", Who: KindPerson + ":owner@acme.com", Where: "machine:web", Service: "pg",
		Key: key, NB: now.Add(-time.Minute), Until: now.Add(time.Hour), NotAfter: now.Add(time.Hour), Digest: digestOf(req)})
	sa := withRequest(t, mustJSON(t, SignedAct{Body: body, Sig: ed25519.Sign(carolKey, append([]byte(GrantActPrefix), body...)), Cert: carol.Raw}), req, f.bobCert)
	bk, _ := leafKeys.Load(string(f.bobCert.Raw))
	carrier, err := DirectCarrier(sa, f.bobCert, bk.(ed25519.PrivateKey))
	check(t, err)
	chain = []*x509.Certificate{f.bobCert, f.o.iss, carrier}
	if _, err := f.web.CheckClient(chain, []string{"pg"}, now); err != nil {
		t.Fatalf("carol's direct grant: %v", err)
	}
	carolID, err = orglog.KeyID(carol.PublicKey)
	check(t, err)
	return f, chain, carol, carolKey, carolID
}

// With no issuer and no session from the approver's machine, carol's
// revoke of her direct grant reaches web through her revoke mailbox,
// which web follows once it checked a grant she signed: web refuses the
// grant within the read's bound, keeps the revoke across a restart, and
// takes no revoke another key signed (spec/crossgrant/CrossGrant.tla
// DeliverM: mutants mailbox-unread, revoke-sig-unchecked,
// revoke-lost-on-restart).
func TestDirectRevokeReachesThroughTheApproversMailbox(t *testing.T) {
	f, chain, carol, carolKey, carolID := carolsGrant(t)
	now := time.Now()
	if got := f.web.Verifier().HeldApprovers(now); len(got) != 1 || got[0] != carolID {
		t.Fatalf("web follows the revoke mailboxes of %v, want carol's key", got)
	}

	mb := &boxes{m: map[string]mailboxclient.Envelope{}, pulls: map[string]int{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		followRevokes(ctx, mb, f.web, 50*time.Millisecond, time.Now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() { cancel(); <-done }()

	// A revoke bob's own key signed, in carol's box (the relay or another
	// member put it there): not taken.
	bobKey, _ := leafKeys.Load(string(f.bobCert.Raw))
	forged := RevokeMessage{Revokes: []json.RawMessage{revokeAct(t, f.o.orgID, "r-1", f.bobCert, bobKey)}}
	mb.put(RevokeMailbox(f.o.orgID, carolID), mustJSON(t, forged))
	time.Sleep(300 * time.Millisecond)
	if _, err := f.web.CheckClient(chain, []string{"pg"}, now); err != nil {
		t.Fatalf("web took a revoke another key signed: %v", err)
	}

	mb.put(RevokeMailbox(f.o.orgID, carolID), mustJSON(t, RevokeMessage{Revokes: []json.RawMessage{revokeAct(t, f.o.orgID, "r-1", carol, carolKey)}}))
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := f.web.CheckClient(chain, []string{"pg"}, now); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("web still admits the grant 5 s after carol's revoke was in her mailbox")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := load(t, f.dir("web")).CheckClient(chain, []string{"pg"}, now); err == nil {
		t.Fatal("web, restarted, admits the grant again: the mailbox's revoke was not kept")
	}
}

// RevokesBy is what carol's machine publishes: the revokes her key
// signed, not the ones it holds from other approvers.
func TestRevokesByIsTheSignersOwn(t *testing.T) {
	f := newGossipFleet(t)
	carol, carolKey := f.o.person(t, "carol-1", "carol@acme.com", "ci")
	bobKey, _ := leafKeys.Load(string(f.bobCert.Raw))
	f.ana.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-1", carol, carolKey), revokeAct(t, f.o.orgID, "r-2", f.bobCert, bobKey)})
	carolID, err := orglog.KeyID(carol.PublicKey)
	check(t, err)
	rm := f.ana.RevokesBy(carolID)
	if len(rm.Revokes) != 1 {
		t.Fatalf("carol's revokes: %d, want 1", len(rm.Revokes))
	}
	var sa SignedAct
	var a GrantAct
	if json.Unmarshal(rm.Revokes[0], &sa) != nil || json.Unmarshal(sa.Body, &a) != nil || a.ID != "r-1" {
		t.Fatalf("carol's revoke: %s", rm.Revokes[0])
	}
}

// Follow, which every serving process runs while it has sessions, reads
// the revoke mailbox of the approver whose grant it checked.
func TestFollowReadsTheApproversRevokeMailbox(t *testing.T) {
	f, chain, carol, carolKey, carolID := carolsGrant(t)
	mb := &boxes{m: map[string]mailboxclient.Envelope{}, pulls: map[string]int{}}
	mb.put(RevokeMailbox(f.o.orgID, carolID), mustJSON(t, RevokeMessage{Revokes: []json.RawMessage{revokeAct(t, f.o.orgID, "r-1", carol, carolKey)}}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		followCRL(ctx, mb, f.web, 50*time.Millisecond, time.Now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := f.web.CheckClient(chain, []string{"pg"}, time.Now()); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the follower did not read carol's revoke mailbox")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
