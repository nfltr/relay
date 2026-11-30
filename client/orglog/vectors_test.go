// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

// vectorFile is testdata/vectors.json: a chain of entries with their
// keys, exact lines, signed bytes and ids, for lane RH2's verifier and
// any second implementation. A P-256 signature is randomised, so only an
// Ed25519 line is re-signed byte for byte; every line's signed bytes and
// id are fixed by its fields.
type vectorFile struct {
	Comment string   `json:"comment"`
	Vectors []vector `json:"vectors"`
	Head    string   `json:"head"`   // the chain's head id
	Admits  []string `json:"admits"` // the KeyIDs the chain admits
}

type vector struct {
	Name    string `json:"name"`
	Alg     string `json:"alg"`     // "p256" or "ed25519"
	Private string `json:"private"` // hex: the P-256 scalar or the Ed25519 seed
	Public  string `json:"public"`  // base64 SPKI DER, as a body carries it
	KeyID   string `json:"key_id"`
	Line    string `json:"line"`
	Signed  string `json:"signed"` // the signed bytes: "nfltr-org-log-v1\u0000" + the line without sig
	ID      string `json:"id"`
}

func private(t *testing.T, s crypto.Signer) (string, string) {
	switch k := s.(type) {
	case ed25519.PrivateKey:
		return "ed25519", hex.EncodeToString(k.Seed())
	case *ecdsa.PrivateKey:
		b, err := k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return "p256", hex.EncodeToString(b)
	}
	t.Fatalf("%T", s)
	return "", ""
}

// vectorChain is the chain the vectors hold: genesis by a P-256 root, a
// person, the admin's machine and its delegation, an invite by the admin
// (Ed25519) and the join it signs.
func vectorChain(t *testing.T) (*fx, []string, []crypto.Signer) {
	f := genesisOnly(t)
	names := []string{"genesis"}
	by := []crypto.Signer{kRoot}
	step := func(name string, s crypto.Signer, op string, body any) {
		f.must(s, op, body)
		names, by = append(names, name), append(by, s)
	}
	step("person-add", kRoot, OpPersonAdd, PersonAdd{Email: "ad@example.com"})
	step("machine-add", kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAdmin), Machine: "ad-1", Person: "ad@example.com", Groups: []string{"ops"}})
	step("delegate", kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin), Person: "ad@example.com", Machine: "ad-1"})
	step("invite", kAdmin, OpInvite, Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: exp})
	step("join", kInv, OpJoin, Join{Key: enc(t, kNew), Machine: "cy-1"})
	return f, names, by
}

func TestVectors(t *testing.T) {
	const path = "testdata/vectors.json"
	if *update {
		f, names, by := vectorChain(t)
		vf := vectorFile{Comment: "nfltr member log entries (relay client/orglog; nfltr docs/decisions/root-held-membership-2026-11-28.md section 1): each line is the exact bytes; signed = \"nfltr-org-log-v1\\u0000\" + the line without its sig member; id = sha256(signed), hex; ECDSA P-256 signs sha256(signed), ASN.1 DER; Ed25519 signs signed itself. Canonical JSON: Go encoding/json field order, no HTML escaping, no spaces."}
		for i, line := range f.log.Chain() {
			e, _ := Parse(line)
			alg, priv := private(t, by[i])
			vf.Vectors = append(vf.Vectors, vector{names[i], alg, priv, enc(t, by[i]), kid(t, by[i]), string(line), string(e.SignedBytes()), e.ID()})
		}
		vf.Head, _ = f.log.Head()
		for k := range f.log.State().Machines {
			vf.Admits = append(vf.Admits, k)
		}
		if len(vf.Admits) == 2 && vf.Admits[0] > vf.Admits[1] {
			vf.Admits[0], vf.Admits[1] = vf.Admits[1], vf.Admits[0]
		}
		b, err := json.MarshalIndent(vf, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Vectors) != 6 {
		t.Fatalf("%d vectors", len(vf.Vectors))
	}
	l := New(vf.Vectors[0].ID)
	algs := map[string]bool{}
	for _, v := range vf.Vectors {
		e, err := Parse([]byte(v.Line))
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if string(e.SignedBytes()) != v.Signed || e.ID() != v.ID {
			t.Fatalf("%s: signed bytes or id differ", v.Name)
		}
		s := signerOf(t, v)
		if err := e.Verify(s.Public()); err != nil || e.By != v.KeyID || enc(t, s) != v.Public {
			t.Fatalf("%s: %v", v.Name, err)
		}
		algs[v.Alg] = true
		// Signing the vector's fields again gives its signed bytes, and for
		// Ed25519 its exact line.
		again, err := Sign(s, Entry{V: e.V, Org: e.Org, N: e.N, Prev: e.Prev, Op: e.Op, At: e.At, Body: e.Body})
		if err != nil {
			t.Fatal(err)
		}
		a, err := Parse(again)
		if err != nil || a.ID() != v.ID || v.Alg == "ed25519" && !bytes.Equal(again, []byte(v.Line)) {
			t.Fatalf("%s: re-signed: %v, %s", v.Name, err, again)
		}
		if err := l.Merge([]byte(v.Line)); err != nil {
			t.Fatal(err)
		}
	}
	if !algs["p256"] || !algs["ed25519"] {
		t.Fatal("the vectors lack an algorithm")
	}
	if h, _ := l.Head(); h != vf.Head {
		t.Fatalf("head %s, want %s", h, vf.Head)
	}
	for _, k := range vf.Admits {
		if _, ok := l.State().Admits(k); !ok {
			t.Fatalf("%s not admitted", k)
		}
	}
}

func signerOf(t *testing.T, v vector) crypto.Signer {
	b, err := hex.DecodeString(v.Private)
	if err != nil {
		t.Fatal(err)
	}
	if v.Alg == "ed25519" {
		return ed25519.NewKeyFromSeed(b)
	}
	k, err := ecdsa.ParseRawPrivateKey(p256(0).(*ecdsa.PrivateKey).Curve, b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// FuzzParse: Parse never panics, and what it takes is canonical: its line
// re-encodes to itself and its id is its signed bytes' (seeds: the
// vectors).
func FuzzParse(f *testing.F) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		f.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(b, &vf); err != nil {
		f.Fatal(err)
	}
	for _, v := range vf.Vectors {
		f.Add([]byte(v.Line))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		e, err := Parse(line)
		if err != nil {
			return
		}
		if !bytes.Equal(e.Line(), line) {
			t.Fatal("taken bytes differ from the line")
		}
		again, err := Parse(e.Line())
		if err != nil || again.ID() != e.ID() {
			t.Fatalf("re-parse: %v", err)
		}
		l := New(e.Org)
		_ = l.Merge(line)
		l.Head()
	})
}
