// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// The bindings of spec/proverif/rootheld.pv the member log holds (lane
// RH1): a member entry is taken only under a signer the root delegated
// (BIND:rh.dlgroot, query 1) and never under the issuer key
// (BIND:rh.notissuer). Each row changes the signer of an honest entry, as
// a relay or the issuer can, and requires a refusal. The model's other
// rh.* ids are the verifier's (lane RH2: client/orgid). `make
// spec-bindings`.

import (
	"crypto"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// rhLater: the model's ids whose rows are the verifier's (client/orgid
// TestRootHeldVerifierModelBindings, lane RH2; one string, so client's
// TestEveryModelBindingHasARow does not take them for rows here).
var rhLater = strings.Fields("rh.apprall rh.apprmember rh.apprpol rh.fresh rh.grantsvc rh.grantwho rh.memberkey rh.nogrant" +
	" rh.cpsigner rh.cporg rh.cphead rh.cpiss rh.cpat rh.cplife") // and the checkpoint's (lane CHECKPOINT: client/orgid checkpoint_bindings_test.go)

// rootHeldBindings: each row signs the honest admin's machine add (or its
// delegation) under another key and requires it refused.
var rootHeldBindings = map[string]func(t *testing.T){
	"rh.dlgroot": func(t *testing.T) {
		add := func(t *testing.T) MachineAdd {
			return MachineAdd{Key: enc(t, kNew), Machine: "new-1", Person: "ana@example.com", Groups: []string{"ops"}}
		}
		refusedUnder(t, kAdmin, kAna, add) // a member's machine key, never delegated
		refusedUnder(t, kAdmin, kAdmin2, add)
		// The delegation itself under an admin's key, not the root's.
		f := newOrg(t)
		f.refused(kAdmin, OpDelegate, Delegate{Key: enc(t, kAna), Person: "ana@example.com", Machine: "ana-1"})
	},
	"rh.notissuer": func(t *testing.T) {
		refusedUnder(t, kAdmin, kIss, func(t *testing.T) MachineAdd {
			return MachineAdd{Key: enc(t, kNew), Machine: "new-1", Person: "ana@example.com", Groups: []string{"ops"}}
		})
	},
}

// refusedUnder: the entry honest signs is taken; the same under other is
// refused on the head and admits nothing held beside it.
func refusedUnder(t *testing.T, honest, other crypto.Signer, body func(*testing.T) MachineAdd) {
	t.Helper()
	f := newOrg(t)
	bad := f.sign(other, OpMachineAdd, body(t))
	f.refused(other, OpMachineAdd, body(t))
	f.log.Merge(bad)
	if admits(f, kNew) {
		t.Fatal("the entry under another signer admits")
	}
	f.must(honest, OpMachineAdd, body(t))
	if !admits(f, kNew) {
		t.Fatal("the honest entry does not admit")
	}
}

func TestRootHeldModelBindings(t *testing.T) {
	src, err := os.ReadFile("../../spec/proverif/rootheld.pv")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range regexp.MustCompile(`BIND:(rh\.[a-z0-9.]+)`).FindAllSubmatch(src, -1) {
		if id := string(m[1]); !slices.Contains(rhLater, id) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	rows := slices.Sorted(func(yield func(string) bool) {
		for k := range rootHeldBindings {
			if !yield(k) {
				return
			}
		}
	})
	if !slices.Equal(ids, rows) {
		t.Fatalf("rootheld.pv's rh.* ids (less RH2's) %v, rows %v", ids, rows)
	}
	for id, row := range rootHeldBindings {
		t.Run(id, row)
	}
}
