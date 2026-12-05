// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orggossip is the head exchange of a member session: both ends of
// a session in organisation mode send their member-log head the root's CRL
// of issuers and the newest checkpoint they hold, inside the session's TLS,
// before its first byte; when they differ, each sends the other at most
// MaxGossipEntries entries it may lack, each takes what it is sent (the log
// checks every entry: a peer can only add what the root or an admin signed,
// and a newer CRL of issuers only the root signs), and the server says
// whether it still admits the client. This is how a removal or an issuer's
// revocation reaches a machine that the relay and the issuer keep in the
// dark: its first session with a member that holds it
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
// when it holds no log), its CRL of issuers (DER; nil: none), its
// newest checkpoint (an orglog.Checkpoint line; nil: none) and its log's
// genesis id (Org; empty from an end of an earlier release).
type Gossip struct {
	Head       string `json:"head"`
	N          uint64 `json:"n"`
	Issuers    []byte `json:"issuers,omitempty"`
	Checkpoint []byte `json:"checkpoint,omitempty"`
	Org        string `json:"org,omitempty"`
	// Revokes: revokes of direct grants the sender holds (an approver's
	// or the root's SignedAct, JSON), at most MaxGossipRevokes: they
	// reach serving machines peer to peer, ahead of the hosted list.
	Revokes [][]byte `json:"revokes,omitempty"`
}

// MaxGossipRevokes bounds the revokes one Gossip carries.
const MaxGossipRevokes = 32

// RevokeTaker is a Gossiper that takes a peer's revokes of direct grants
// (before the server's admit).
type RevokeTaker interface {
	TakeRevokes(revokes [][]byte) (changed bool)
}

// Cross-organisation exchange: a vendor's engineer on a customer's grant. When
// the two Orgs differ, the server sends none of its own log and the client
// sends a VendorProof: what the serving machine needs to check the client's
// chain in the vendor's own log (orgid's Vendor verifier), which the client's
// Gossip's checkpoint and CRL of issuers complete. The server takes it
// (VendorTaker) only for an organisation a grant its own root or approver
// signed names, then checks the client again: its verdict is the session's.

// VendorProof is a client's organisation as a serving machine of another
// one checks it: its root and recovery certificates, the issuer that
// certified the client and that issuer's CRL (DER), and its log's entries
// (one frame: at most 1 MiB in all).
type VendorProof struct {
	Root     []byte   `json:"root"`
	Recovery []byte   `json:"recovery"`
	Issuer   []byte   `json:"issuer"`
	CRL      []byte   `json:"crl,omitempty"`
	Entries  [][]byte `json:"entries"`
}

// VendorProver is a client's Gossiper that can prove its organisation to
// a serving machine of another (orgid.Identity).
type VendorProver interface {
	VendorProof() VendorProof
}

// VendorTaker is a serving machine's Gossiper that takes a client's
// organisation (org, its log's genesis id) from peer, the client's Gossip,
// and p.
type VendorTaker interface {
	TakeVendor(org string, peer Gossip, p VendorProof) error
}

// ErrVendorUnheld: a client's cross-organisation grant stands, but the
// serving machine does not hold the client's organisation's log,
// checkpoint and CRL that admit it; the session's head exchange carries
// them (ServeVendor).
var ErrVendorUnheld = errors.New("org: this machine does not hold what admits the client in its own organisation: the session's head exchange carries it")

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
	if peer.Org != "" && mine.Org != "" && peer.Org != mine.Org {
		return false, crossOrg(rw, g, server, peer, admit)
	}
	if t, ok := g.(RevokeTaker); ok && len(peer.Revokes) > 0 {
		changed = t.TakeRevokes(peer.Revokes[:min(len(peer.Revokes), MaxGossipRevokes)])
	}
	if peer.Head == mine.Head && peer.N == mine.N && bytes.Equal(peer.Issuers, mine.Issuers) && bytes.Equal(peer.Checkpoint, mine.Checkpoint) {
		return changed, nil
	}
	var in gossipEntries
	if err := exchange(rw, gossipEntries{Entries: g.GossipLines(peer.Head, peer.N)}, &in); err != nil {
		return false, err
	}
	if len(in.Entries) > MaxGossipEntries {
		in.Entries = in.Entries[:MaxGossipEntries]
	}
	took, _ := g.TakeGossip(in.Entries, peer.Issuers, peer.Checkpoint) // a peer's bad entry is refused, the rest taken
	changed = changed || took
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

// crossOrg is ExchangeHeads between two organisations (peer, the
// client's Gossip): the client sends its VendorProof (none: an empty
// one) and reads the verdict; the server sends nothing of its own log,
// takes the proof (VendorTaker; a server that is none refuses) and checks
// the client again (admit).
func crossOrg(rw io.ReadWriter, g Gossiper, server bool, peer Gossip, admit func() error) error {
	if server {
		var p VendorProof
		if err := exchange(rw, gossipEntries{}, &p); err != nil {
			return err
		}
		var v gossipVerdict
		t, ok := g.(VendorTaker)
		switch {
		case !ok:
			v.Refused = "a session of another organisation"
		default:
			if err := t.TakeVendor(peer.Org, peer, p); err != nil {
				v.Refused = err.Error()
			} else if admit != nil {
				if err := admit(); err != nil {
					v.Refused = err.Error()
				}
			}
		}
		if err := writeFrame(rw, v); err != nil {
			return err
		}
		if v.Refused != "" {
			return fmt.Errorf("%w: %s", ErrGossipRefused, v.Refused)
		}
		return nil
	}
	var p VendorProof
	if vp, ok := g.(VendorProver); ok {
		p = vp.VendorProof()
	}
	var in gossipEntries
	if err := exchange(rw, p, &in); err != nil {
		return err
	}
	var v gossipVerdict
	if err := readFrame(rw, &v); err != nil {
		return err
	}
	if v.Refused != "" {
		return fmt.Errorf("%w: %s", ErrGossipRefused, v.Refused)
	}
	return nil
}

// ErrNotCrossOrg: a client whose admission waits for its organisation
// named none, or the server's (ServeVendor): it is sent nothing more.
var ErrNotCrossOrg = errors.New("org: the client named no organisation of its own")

// ServeVendor is the serving end's exchange with a client whose
// admission waits for its organisation (ErrVendorUnheld; g a VendorTaker):
// the cross-organisation exchange, never a member's, so the client is sent
// none of g's log.
// admit checks the client once its organisation was taken; its error is
// the verdict and the session's refusal.
func ServeVendor(rw io.ReadWriter, g Gossiper, admit func() error) error {
	mine := g.Gossip()
	var peer Gossip
	if err := exchange(rw, mine, &peer); err != nil {
		return err
	}
	if peer.Org == "" || peer.Org == mine.Org {
		return ErrNotCrossOrg
	}
	return crossOrg(rw, g, true, peer, admit)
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
