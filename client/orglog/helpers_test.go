// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"
	"testing"
	"time"
)

// Fixed keys: key(i) is the Ed25519 key of seed i; p256(i) a P-256 key.
func key(i byte) crypto.Signer {
	seed := make([]byte, ed25519.SeedSize)
	seed[0], seed[31] = i, 0x5a
	return ed25519.NewKeyFromSeed(seed)
}

func p256(i byte) crypto.Signer {
	d := make([]byte, 32)
	d[31], d[0] = i, 0x11
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		panic(err)
	}
	return k
}

func enc(t testing.TB, s crypto.Signer) string {
	t.Helper()
	k, err := EncodeKey(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func kid(t testing.TB, s crypto.Signer) string {
	t.Helper()
	id, err := KeyID(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var (
	t0  = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	at  = "2026-11-30T09:00:00Z"
	exp = "2026-12-07T09:00:00Z" // a one-shot key's expiry: t0 + 7 days
)

// The cast: the root, two recovery keys, the issuer (no key of the log),
// an admin's machine key, ana's and bob's machines, an invite and a code.
var (
	kRoot, kRec1, kRec2, kRoot2 = p256(1), key(2), key(3), key(4)
	kIss, kAdmin, kAna, kAna2   = key(5), key(6), key(7), key(8)
	kBob, kInv, kCode, kNew     = key(9), key(10), key(11), key(12)
	kAdmin2                     = key(13)
)

// fx is an organisation's log under test, with its chosen head.
type fx struct {
	t   testing.TB
	log *Log
}

// newOrg is a log with genesis, ana and bob as persons, the admin (ana's
// person ad@example.com) delegated, ana's and bob's machines.
func newOrg(t testing.TB) *fx {
	t.Helper()
	f := genesisOnly(t)
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "ad@example.com"})
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "ana@example.com"})
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "bob@example.com"})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAdmin), Machine: "ad-1", Person: "ad@example.com", Groups: []string{"ops"}})
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin), Person: "ad@example.com", Machine: "ad-1"})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna), Machine: "ana-1", Person: "ana@example.com", Groups: []string{"ops", "web"}})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kBob), Machine: "bob-1", Person: "bob@example.com", Groups: []string{"db"}})
	return f
}

func genesisOnly(t testing.TB) *fx {
	t.Helper()
	g := genesisLine(t)
	e, err := Parse(g)
	if err != nil {
		t.Fatal(err)
	}
	f := &fx{t: t, log: New(e.ID())}
	if err := f.log.Append(g, t0); err != nil {
		t.Fatal(err)
	}
	return f
}

func genesisLine(t testing.TB) []byte {
	t.Helper()
	body, err := Body(Genesis{Name: "example", Root: enc(t, kRoot), Recovery: []string{enc(t, kRec1), enc(t, kRec2)}, Domains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	line, err := Sign(kRoot, Entry{V: 1, N: 1, Prev: ZeroID, Op: OpGenesis, At: at, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// on signs op on the entry with id prev at n (a fork when prev is not
// the head).
func (f *fx) on(prev string, n uint64, s crypto.Signer, op string, body any) []byte {
	f.t.Helper()
	b, err := Body(body)
	if err != nil {
		f.t.Fatal(err)
	}
	line, err := Sign(s, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: prev, Op: op, At: at, Body: b})
	if err != nil {
		f.t.Fatal(err)
	}
	return line
}

// sign signs op on the head.
func (f *fx) sign(s crypto.Signer, op string, body any) []byte {
	f.t.Helper()
	h, n := f.log.Head()
	return f.on(h, n, s, op, body)
}

// must appends op on the head; it must be taken.
func (f *fx) must(s crypto.Signer, op string, body any) []byte {
	f.t.Helper()
	line := f.sign(s, op, body)
	if err := f.log.Append(line, t0); err != nil {
		f.t.Fatalf("%s: %v", op, err)
	}
	return line
}

// refused: op on the head is refused for its authority.
func (f *fx) refused(s crypto.Signer, op string, body any) {
	f.t.Helper()
	err := f.log.Append(f.sign(s, op, body), t0)
	if !errors.Is(err, ErrAuthority) {
		f.t.Fatalf("%s: %v, want ErrAuthority", op, err)
	}
}

func id(t testing.TB, line []byte) string {
	t.Helper()
	e, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	return e.ID()
}

func admits(f *fx, s crypto.Signer) bool {
	_, ok := f.log.State().Admits(kid(f.t, s))
	return ok
}
