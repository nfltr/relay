// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// A checkpoint (owner decision 2026-11-30, the design's
// question 1, answer (a); spec/rootheld/MemberLog.tla Cp, CpValid,
// CpTakes, Fresh): the root or a delegated admin signs the head of the log
// it holds and the number of the root's CRL of issuers it holds, with the
// time it signed and a life of at most MaxCheckpointLife. A serving machine
// admits nothing once its newest checkpoint has lapsed, and takes one only
// when it holds what it names, so a removal or an issuer's revocation that
// the relay and the issuer withhold from it is refused at most a life
// after it was made: every checkpoint signed after it names it, every one
// signed before has lapsed. A checkpoint is no log entry (it extends no
// chain and is never merged): it is a signed statement about one.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"
)

// CheckpointPrefix is the domain separation of a checkpoint's signature
// (never a log entry's, Prefix).
const CheckpointPrefix = "nfltr-org-checkpoint-v1\x00"

// MaxCheckpointLife is the longest life a verifier takes (the owner's 7
// days); CheckpointRenew the age at which an admin machine signs a new one
// (nfltr daemon, every hour after); CheckpointWarn the age from which the
// agent and nfltr org status warn that no admin machine has renewed.
const (
	MaxCheckpointLife = 7 * 24 * time.Hour
	CheckpointRenew   = 3 * 24 * time.Hour
	CheckpointWarn    = 5 * 24 * time.Hour
)

// ErrCheckpoint: a line that is no well-formed checkpoint, or one the log
// held does not support (its org, its head, its signer).
var ErrCheckpoint = errors.New("orglog: bad checkpoint")

// Checkpoint is one checkpoint line. Issuers is the decimal number of the
// root's CRL of issuers its signer held ("0": none); CRL the newest issuer
// CRL number it held (omitted: none; the relay server's
// spec/HostedIssuer/HostedRemove.tla Checkpoint); At is RFC 3339 in UTC
// to the second; Life is in seconds.
type Checkpoint struct {
	V       int    `json:"v"`
	Org     string `json:"org"`
	Head    string `json:"head"`
	N       uint64 `json:"n"`
	Issuers string `json:"issuers"`
	CRL     string `json:"crl,omitempty"`
	At      string `json:"at"`
	Life    int64  `json:"life"`
	By      string `json:"by"`
	Sig     string `json:"sig,omitempty"`

	line, signed []byte
	at           time.Time
	issuers      *big.Int
	crl          int64
}

// NewCheckpoint is the checkpoint of l's head and the CRL of issuers
// numbered issuers (nil: none) at now, with the longest life, for
// SignCheckpoint.
func NewCheckpoint(l *Log, issuers *big.Int, now time.Time) Checkpoint {
	head, n := l.Head()
	is := "0"
	if issuers != nil {
		is = issuers.String()
	}
	return Checkpoint{V: 1, Org: l.org, Head: head, N: n, Issuers: is, At: now.UTC().Format(time.RFC3339),
		Life: int64(MaxCheckpointLife / time.Second)}
}

func (c *Checkpoint) unsigned() ([]byte, error) {
	u := *c
	u.Sig = ""
	return encode(&u)
}

// SignCheckpoint completes c (By from s's key; Sig) and returns its line.
func SignCheckpoint(s crypto.Signer, c Checkpoint) ([]byte, error) {
	id, err := KeyID(s.Public())
	if err != nil {
		return nil, err
	}
	c.By, c.Sig = id, ""
	u, err := c.unsigned()
	if err != nil {
		return nil, err
	}
	var opts crypto.SignerOpts = crypto.SHA256
	if _, ok := s.Public().(ed25519.PublicKey); ok {
		opts = crypto.Hash(0)
	}
	sig, err := crypto.SignMessage(s, rand.Reader, append([]byte(CheckpointPrefix), u...), opts)
	if err != nil {
		return nil, err
	}
	c.Sig = base64.StdEncoding.EncodeToString(sig)
	return encode(&c)
}

// ParseCheckpoint reads one checkpoint line in its canonical form. Its
// signature and signer are CheckCheckpoint's, against a log.
func ParseCheckpoint(line []byte) (*Checkpoint, error) {
	var c Checkpoint
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckpoint, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: data after it", ErrCheckpoint)
	}
	if c.V != 1 || c.Sig == "" || !isID(c.Org) || !isID(c.Head) || !isID(c.By) || c.N == 0 {
		return nil, fmt.Errorf("%w: bad v, sig, org, head, by or n", ErrCheckpoint)
	}
	if c.Life <= 0 || c.Life > int64(MaxCheckpointLife/time.Second) {
		return nil, fmt.Errorf("%w: life %ds is not within (0, %s]", ErrCheckpoint, c.Life, MaxCheckpointLife)
	}
	at, err := time.Parse(time.RFC3339, c.At)
	if err != nil || at.UTC().Format(time.RFC3339) != c.At {
		return nil, fmt.Errorf("%w: at %q is not RFC 3339 UTC", ErrCheckpoint, c.At)
	}
	is, ok := new(big.Int).SetString(c.Issuers, 10)
	if !ok || is.Sign() < 0 || is.String() != c.Issuers {
		return nil, fmt.Errorf("%w: issuers %q", ErrCheckpoint, c.Issuers)
	}
	var crl int64
	if c.CRL != "" {
		n, err := strconv.ParseInt(c.CRL, 10, 64)
		if err != nil || n < 1 || strconv.FormatInt(n, 10) != c.CRL {
			return nil, fmt.Errorf("%w: crl %q", ErrCheckpoint, c.CRL)
		}
		crl = n
	}
	if b, err := encode(&c); err != nil || !bytes.Equal(b, line) {
		return nil, fmt.Errorf("%w: not in its canonical form", ErrCheckpoint)
	}
	u, err := c.unsigned()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckpoint, err)
	}
	c.line, c.signed, c.at, c.issuers, c.crl = bytes.Clone(line), append([]byte(CheckpointPrefix), u...), at, is, crl
	return &c, nil
}

// Line is the checkpoint's exact bytes.
func (c *Checkpoint) Line() []byte { return bytes.Clone(c.line) }

// Time is when it was signed (its signer's clock).
func (c *Checkpoint) Time() time.Time { return c.at }

// Until is when it lapses: At plus Life.
func (c *Checkpoint) Until() time.Time { return c.at.Add(time.Duration(c.Life) * time.Second) }

// IssuersNumber is the number of the CRL of issuers it names (0: none).
func (c *Checkpoint) IssuersNumber() *big.Int { return new(big.Int).Set(c.issuers) }

// CRLNumber is the newest issuer CRL number its signer held (0: none).
func (c *Checkpoint) CRLNumber() int64 { return c.crl }

// CheckCheckpoint: c is of l's organisation, names a head l holds on its
// chosen chain (every entry of it valid; the chain l's state is computed
// from: a checkpoint of another branch says nothing about it), and is signed by
// l's root or an admin l's state holds now (MemberLog.tla CpValid: an
// undelegated admin's or a rotated-out root's checkpoints are refused,
// whatever they name; the issuer, the relay and a machine sign none).
func (l *Log) CheckCheckpoint(c *Checkpoint) error {
	if c.Org != l.org {
		return fmt.Errorf("%w: of organisation %s, not %s", ErrCheckpoint, short(c.Org), short(l.org))
	}
	res := l.result()
	h := l.entries[c.Head]
	if h == nil {
		return fmt.Errorf("%w: names head %s, which this log does not hold", ErrCheckpoint, short(c.Head))
	}
	if h.N != c.N {
		return fmt.Errorf("%w: names head %s at n %d, which is at %d", ErrCheckpoint, short(c.Head), c.N, h.N)
	}
	if h.N > uint64(len(res.chain)) || res.chain[h.N-1] != h {
		return fmt.Errorf("%w: names head %s, which is not on this log's chosen chain", ErrCheckpoint, short(c.Head))
	}
	st := res.state
	if _, admin := st.Admins[c.By]; c.By != st.Root && !admin {
		return fmt.Errorf("%w: signed by %s, neither the root nor an admin", ErrCheckpoint, short(c.By))
	}
	pub := st.keys[c.By]
	if pub == nil {
		return fmt.Errorf("%w: no key for %s", ErrCheckpoint, short(c.By))
	}
	e := Entry{By: c.By, Sig: c.Sig, signed: c.signed}
	if err := e.Verify(pub); err != nil {
		return fmt.Errorf("%w: %v", ErrCheckpoint, err)
	}
	return nil
}
