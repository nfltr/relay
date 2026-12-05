// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orglog is the organisation's member log
// (spec/rootheld/MemberLog.tla): one JSON line per entry, hash-chained,
// signed by the root, an admin the root delegated, a machine of the same
// person, or a one-shot invite or add-code key. Every function is
// deterministic over its explicit inputs: no check reads a clock (an
// entry's at is informational; Log.Append, the sequencer's step, takes now
// for the one-shot keys' expiry) and nothing does I/O. Standard library
// only.
package orglog

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Prefix is the domain separation of a log entry's signature: the signed
// bytes are Prefix followed by the entry's line without its sig.
const Prefix = "nfltr-org-log-v1\x00"

// ZeroID is genesis's prev.
var ZeroID = strings.Repeat("0", 64)

// The operations (the design's "Operations and who may sign them").
const (
	OpGenesis       = "genesis"
	OpRotate        = "rotate"
	OpDelegate      = "delegate"
	OpUndelegate    = "undelegate"
	OpPersonAdd     = "person-add"
	OpPersonRemove  = "person-remove"
	OpMachineAdd    = "machine-add"
	OpMachineRemove = "machine-remove"
	OpMachineMove   = "machine-move"
	OpInvite        = "invite"
	OpJoin          = "join"
	OpCode          = "code"
	OpRedeem        = "redeem"
	OpApprovers     = "approvers"
	// An approver key: a person's WebAuthn passkey that signs grant acts
	// only (nfltr docs/design/phone-approve.md), and its removal.
	OpApproverKey       = "approver-key"
	OpApproverKeyRemove = "approver-key-remove"
)

// ErrEntry: a line that is no well-formed entry (its syntax, its
// canonical bytes, its signature).
var ErrEntry = errors.New("orglog: bad entry")

// Entry is one line of the log. Line holds the exact bytes received or
// signed; every check is over them, never over a re-encoding.
type Entry struct {
	V    int             `json:"v"`
	Org  string          `json:"org"` // the genesis id; empty in genesis itself
	N    uint64          `json:"n"`
	Prev string          `json:"prev"`
	Op   string          `json:"op"`
	By   string          `json:"by"` // KeyID of the signer
	At   string          `json:"at"` // the signer's clock, informational
	Body json.RawMessage `json:"body"`
	Sig  string          `json:"sig,omitempty"`

	line, signed []byte
	id           string
}

// The bodies, one per op. Keys are base64 SPKI DER (Key fields) or KeyIDs
// (the subjects of removals and moves).
type (
	Genesis struct {
		Name     string   `json:"name"`
		Root     string   `json:"root"`
		Recovery []string `json:"recovery"` // two keys; either one rotates
		Domains  []string `json:"domains"`  // the name constraints
	}
	Rotate struct {
		Root string `json:"root"`
	}
	Delegate struct {
		Key     string `json:"key"`
		Person  string `json:"person"`
		Machine string `json:"machine"`
	}
	Undelegate struct {
		Key string `json:"key"`
	}
	PersonAdd struct {
		Email string `json:"email"`
		Guest bool   `json:"guest"`
	}
	PersonRemove struct {
		Email string `json:"email"`
	}
	MachineAdd struct {
		Key     string   `json:"key"`
		Machine string   `json:"machine"`
		Person  string   `json:"person"`
		Groups  []string `json:"groups"`
	}
	MachineRemove struct {
		Key string `json:"key"`
	}
	MachineMove struct {
		Key    string   `json:"key"`
		Groups []string `json:"groups"`
	}
	Invite struct {
		Key     string   `json:"key"`
		Email   string   `json:"email"`
		Guest   bool     `json:"guest"`
		Expires string   `json:"expires"`          // RFC 3339
		Groups  []string `json:"groups,omitempty"` // the joining machine's (the sign-in rule's); none: no group
	}
	// Join and Redeem: the device's own machine key and name, signed by
	// the invite or code key.
	Join struct {
		Key     string `json:"key"`
		Machine string `json:"machine"`
	}
	Code struct {
		Key     string   `json:"key"`
		Person  string   `json:"person"`
		Groups  []string `json:"groups"`
		Expires string   `json:"expires"`
	}
	Redeem    Join
	Approvers struct {
		Service string   `json:"service"`
		Place   string   `json:"place"`
		Persons []string `json:"persons"`
		// MaxS: the longest grant, in seconds, an approver of the
		// service may sign (0: no cap); serving machines refuse a
		// grant longer than it (spec/ApproveDirect cap).
		MaxS int64 `json:"max_s,omitempty"`
	}
	// ApproverKey: Key (P-256 SPKI, base64) is Person's passkey for the
	// WebAuthn relying party RPID, used on the page at Origin; or, RPID
	// and Origin empty, a phone app's key (Android Keystore, StrongBox
	// where present), which signs the act's challenge itself. Scope, the
	// root's delegation: the WHERE/SERVICE places it answers for (empty:
	// every service its person approves; a phone app's key needs one).
	ApproverKey struct {
		Key    string   `json:"key"`
		Person string   `json:"person"`
		RPID   string   `json:"rp_id"`
		Origin string   `json:"origin"`
		Scope  []string `json:"scope,omitempty"`
	}
	ApproverKeyRemove struct {
		Key string `json:"key"` // KeyID
	}
)

// bodyFor is the body type of op.
func bodyFor(op string) (any, bool) {
	switch op {
	case OpGenesis:
		return &Genesis{}, true
	case OpRotate:
		return &Rotate{}, true
	case OpDelegate:
		return &Delegate{}, true
	case OpUndelegate:
		return &Undelegate{}, true
	case OpMachineRemove:
		return &MachineRemove{}, true
	case OpPersonAdd:
		return &PersonAdd{}, true
	case OpPersonRemove:
		return &PersonRemove{}, true
	case OpMachineAdd:
		return &MachineAdd{}, true
	case OpMachineMove:
		return &MachineMove{}, true
	case OpInvite:
		return &Invite{}, true
	case OpJoin:
		return &Join{}, true
	case OpRedeem:
		return &Redeem{}, true
	case OpCode:
		return &Code{}, true
	case OpApprovers:
		return &Approvers{}, true
	case OpApproverKey:
		return &ApproverKey{}, true
	case OpApproverKeyRemove:
		return &ApproverKeyRemove{}, true
	}
	return nil, false
}

// encode is the canonical encoding: encoding/json of the value, HTML
// characters unescaped, no trailing newline.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Body encodes a body for Entry.Body in its canonical form.
func Body(v any) (json.RawMessage, error) { return encode(v) }

// unsigned is e's line without sig (the bytes after Prefix).
func (e *Entry) unsigned() ([]byte, error) {
	c := *e
	c.Sig = ""
	return encode(&c)
}

// Parse reads one line: its fields, then its canonical bytes (a line
// whose re-encoding differs, in field order, spacing or escapes, is
// refused, so one entry has one byte form), its body for its op. The
// signature is checked by Verify, against the key the log binds to By.
func Parse(line []byte) (*Entry, error) {
	var e Entry
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEntry, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: data after the entry", ErrEntry)
	}
	if e.V != 1 {
		return nil, fmt.Errorf("%w: version %d", ErrEntry, e.V)
	}
	if e.Sig == "" {
		return nil, fmt.Errorf("%w: no signature", ErrEntry)
	}
	if !isID(e.Prev) || !isID(e.By) || e.Org != "" && !isID(e.Org) || e.N == 0 {
		return nil, fmt.Errorf("%w: bad n, prev, by or org", ErrEntry)
	}
	body, ok := bodyFor(e.Op)
	if !ok {
		return nil, fmt.Errorf("%w: unknown op %q", ErrEntry, e.Op)
	}
	bd := json.NewDecoder(bytes.NewReader(e.Body))
	bd.DisallowUnknownFields()
	if err := bd.Decode(body); err != nil {
		return nil, fmt.Errorf("%w: %s body: %v", ErrEntry, e.Op, err)
	}
	if b, err := encode(body); err != nil || !bytes.Equal(b, e.Body) {
		return nil, fmt.Errorf("%w: %s body not in its canonical form", ErrEntry, e.Op)
	}
	if b, err := encode(&e); err != nil || !bytes.Equal(b, line) {
		return nil, fmt.Errorf("%w: not in its canonical form", ErrEntry)
	}
	u, err := e.unsigned()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEntry, err)
	}
	e.line = bytes.Clone(line)
	e.signed = append([]byte(Prefix), u...)
	sum := sha256.Sum256(e.signed)
	e.id = hex.EncodeToString(sum[:])
	return &e, nil
}

func isID(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// Line is the entry's exact bytes.
func (e *Entry) Line() []byte { return bytes.Clone(e.line) }

// SignedBytes is Prefix followed by the line without sig.
func (e *Entry) SignedBytes() []byte { return bytes.Clone(e.signed) }

// ID is the entry id: the SHA-256 of its signed bytes, hex.
func (e *Entry) ID() string { return e.id }

// decode is e's body as its op's type.
func (e *Entry) decode(v any) error { return json.Unmarshal(e.Body, v) }

// Sign completes e (By from s's key; Sig) and returns its line. e's V,
// Org, N, Prev, Op, At and Body are the caller's.
func Sign(s crypto.Signer, e Entry) ([]byte, error) {
	id, err := KeyID(s.Public())
	if err != nil {
		return nil, err
	}
	e.By, e.Sig = id, ""
	u, err := e.unsigned()
	if err != nil {
		return nil, err
	}
	msg := append([]byte(Prefix), u...)
	var opts crypto.SignerOpts = crypto.SHA256
	if _, ok := s.Public().(ed25519.PublicKey); ok {
		opts = crypto.Hash(0)
	}
	sig, err := crypto.SignMessage(s, rand.Reader, msg, opts)
	if err != nil {
		return nil, err
	}
	e.Sig = base64.StdEncoding.EncodeToString(sig)
	return encode(&e)
}

// Verify checks e's signature under pub, whose KeyID must be e.By.
func (e *Entry) Verify(pub crypto.PublicKey) error {
	id, err := KeyID(pub)
	if err != nil || id != e.By {
		return fmt.Errorf("%w: signed by %s, not by the key given", ErrEntry, e.By)
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil {
		return fmt.Errorf("%w: sig: %v", ErrEntry, err)
	}
	ok := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(e.signed)
		ok = ecdsa.VerifyASN1(k, sum[:], sig)
	case ed25519.PublicKey:
		ok = ed25519.Verify(k, e.signed, sig)
	}
	if !ok {
		return fmt.Errorf("%w: bad signature", ErrEntry)
	}
	return nil
}

// KeyID is the SHA-256 of pub's SPKI DER, hex: an entry's by and the
// subject of removals.
func KeyID(pub crypto.PublicKey) (string, error) {
	der, err := spki(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// EncodeKey is pub's SPKI DER, base64: a body's key.
func EncodeKey(pub crypto.PublicKey) (string, error) {
	der, err := spki(pub)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

func spki(pub crypto.PublicKey) ([]byte, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%w: ECDSA keys are P-256", ErrEntry)
		}
	case ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("%w: a %T key: P-256 or Ed25519 only", ErrEntry, pub)
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// decodeKey is a body's key and its KeyID.
func decodeKey(s string) (crypto.PublicKey, string, error) {
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, "", fmt.Errorf("%w: key: %v", ErrEntry, err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, "", fmt.Errorf("%w: key: %v", ErrEntry, err)
	}
	if b, err := spki(pub); err != nil || !bytes.Equal(b, der) {
		return nil, "", fmt.Errorf("%w: key: P-256 or Ed25519 SPKI only", ErrEntry)
	}
	id, _ := KeyID(pub)
	return pub, id, nil
}
