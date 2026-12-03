// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha512"
	"errors"
	"math/big"
	"slices"
)

func hpkeSuite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.ChaCha20Poly1305() }

// x25519Public is an Ed25519 public key's X25519 image, u = (1+y)/(1-y)
// mod p (RFC 7748 section 4.1), the key x25519Private's scalar has: what
// age's ssh-ed25519 recipients and libsodium's crypto_sign_ed25519_pk_to_
// curve25519 do. The key is public, so math/big's timing does not matter;
// the issuer takes it from a CSR whose signature it checked, so it is a
// point of the curve.
func x25519Public(pub ed25519.PublicKey) (*ecdh.PublicKey, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 key")
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	b := slices.Clone(pub)
	b[31] &= 0x7f // x's sign
	slices.Reverse(b)
	y := new(big.Int).SetBytes(b)
	den := new(big.Int).Mod(new(big.Int).Sub(big.NewInt(1), y), p)
	if y.Cmp(p) >= 0 || den.Sign() == 0 {
		return nil, errors.New("not an Ed25519 key")
	}
	u := new(big.Int).Add(big.NewInt(1), y)
	u.Mul(u, den.ModInverse(den, p)).Mod(u, p)
	out := u.FillBytes(make([]byte, 32))
	slices.Reverse(out)
	return ecdh.X25519().NewPublicKey(out)
}

// x25519Private is the X25519 key of an Ed25519 private key: the first
// half of SHA-512 of its seed, which X25519 clamps as Ed25519 does.
func x25519Private(key ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	h := sha512.Sum512(key.Seed())
	return ecdh.X25519().NewPrivateKey(h[:32])
}
