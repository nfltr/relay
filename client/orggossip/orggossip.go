// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orggossip is the head exchange of a member session (nfltr
// docs/decisions/root-held-membership-2026-11-28.md section 2, lane RH2):
// both ends of a session in organisation mode send their member-log head
// the root's CRL of issuers and the newest checkpoint they hold (lane
// CHECKPOINT), inside the session's TLS, before
// its first byte; when they differ, each sends the other at most
// MaxGossipEntries entries it may lack, each takes what it is sent (the log
// checks every entry: a peer can only add what the root or an admin
// signed, and a newer CRL of issuers only the root signs), and the server
// says whether it still admits the client. This is how a removal or an
// issuer's revocation reaches a machine that the relay and the issuer keep
// in the dark: its first session with a member that holds it
// (spec/rootheld/MemberLog.tla Sync, SessionsAdmitted). Prior art: the
// anti-entropy exchange of gossip protocols (Demers et al., 1987) over a
// hash-chained log, as Tailnet Lock's nodes exchange their AUMs.
//
// A session runs it when its ALPN protocol ends in GossipALPNSuffix: the
// client offers that protocol first, a server that speaks it selects it,
// and either end of an older release still meets the other without it.
package orggossip

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// GossipALPNSuffix marks a session protocol whose ends run ExchangeHeads.
const GossipALPNSuffix = "+log1"

// MaxGossipEntries bounds the entries one end sends in one session; the
// rest come in the next.
const MaxGossipEntries = 256

const maxGossipFrame = 1 << 20

// ErrGossipRefused: the server no longer admits the client after taking
// what the session's exchange brought.
var ErrGossipRefused = errors.New("org: the service refused this machine after the session's head exchange")

// Gossiper is a machine's side of the exchange: the head of its log and
// the CRL of issuers it holds, the entries a peer at a head may lack, and
// the taking (and keeping) of what a peer sent.
type Gossiper interface {
	Gossip() Gossip
	GossipLines(head string, n uint64) [][]byte
	TakeGossip(lines [][]byte, issuers, checkpoint []byte) (changed bool, err error)
}

// Gossip is the first frame of each end: its log's head (id and n; empty
// when it holds no log), its CRL of issuers (DER; nil: none) and its
// newest checkpoint (an orglog.Checkpoint line; nil: none).
type Gossip struct {
	Head       string `json:"head"`
	N          uint64 `json:"n"`
	Issuers    []byte `json:"issuers,omitempty"`
	Checkpoint []byte `json:"checkpoint,omitempty"`
}

type gossipEntries struct {
	Entries [][]byte `json:"entries"`
}

type gossipVerdict struct {
	Refused string `json:"refused,omitempty"`
}

// ExchangeHeads runs the exchange on a session's TLS stream rw: server is
// the serving end, whose admit re-checks the client after taking (nil:
// none). It returns whether this end took anything. A client's error is
// ErrGossipRefused when the server refused it.
func ExchangeHeads(rw io.ReadWriter, g Gossiper, server bool, admit func() error) (changed bool, err error) {
	mine := g.Gossip()
	var peer Gossip
	if err := exchange(rw, mine, &peer); err != nil {
		return false, err
	}
	if peer.Head == mine.Head && peer.N == mine.N && bytes.Equal(peer.Issuers, mine.Issuers) && bytes.Equal(peer.Checkpoint, mine.Checkpoint) {
		return false, nil
	}
	var in gossipEntries
	if err := exchange(rw, gossipEntries{Entries: g.GossipLines(peer.Head, peer.N)}, &in); err != nil {
		return false, err
	}
	if len(in.Entries) > MaxGossipEntries {
		in.Entries = in.Entries[:MaxGossipEntries]
	}
	changed, _ = g.TakeGossip(in.Entries, peer.Issuers, peer.Checkpoint) // a peer's bad entry is refused, the rest taken
	if !server {
		var v gossipVerdict
		if err := readFrame(rw, &v); err != nil {
			return changed, err
		}
		if v.Refused != "" {
			return changed, fmt.Errorf("%w: %s", ErrGossipRefused, v.Refused)
		}
		return changed, nil
	}
	var v gossipVerdict
	if admit != nil {
		if err := admit(); err != nil {
			v.Refused = err.Error()
		}
	}
	if err := writeFrame(rw, v); err != nil {
		return changed, err
	}
	if v.Refused != "" {
		return changed, fmt.Errorf("%w: %s", ErrGossipRefused, v.Refused)
	}
	return changed, nil
}

// exchange writes out while it reads in (both ends write first: a frame
// larger than the transport's buffers must not wait for the other's read).
func exchange(rw io.ReadWriter, out, in any) error {
	werr := make(chan error, 1)
	go func() { werr <- writeFrame(rw, out) }()
	rerr := readFrame(rw, in)
	if err := <-werr; err != nil {
		return err
	}
	return rerr
}

func writeFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxGossipFrame {
		return errors.New("org: head exchange frame too large")
	}
	_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)) // #nosec G115 -- bounded above
	return err
}

func readFrame(r io.Reader, v any) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > maxGossipFrame {
		return errors.New("org: head exchange frame too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
