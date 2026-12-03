// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/ed25519"
	"testing"
)

// The machine's X25519 key (from its Ed25519 seed) and the issuer's image
// of its Ed25519 public key agree.
func TestX25519OfEd25519(t *testing.T) {
	for range 64 {
		k := newKey(t)
		priv, err := x25519Private(k)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := x25519Public(k.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		if !pub.Equal(priv.PublicKey()) {
			t.Fatalf("x25519Public = %x, the seed's X25519 key %x", pub.Bytes(), priv.PublicKey().Bytes())
		}
	}
	if _, err := x25519Public(make(ed25519.PublicKey, 31)); err == nil {
		t.Fatal("a 31-byte key converted")
	}
}
