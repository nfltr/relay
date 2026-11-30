// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The checkpoint's bindings of spec/proverif/rootheld.pv (lane
// CHECKPOINT, query 9): a verifier takes a checkpoint only under the
// root's or a delegated admin's signature over every field. Each row
// changes one field of an honest checkpoint, as the relay or the issuer
// can, and requires a refusal; the honest one is taken. `make
// spec-bindings`.

import (
	"encoding/json"
	"maps"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

// TestRootHeldCheckpointModelBindings: every rh.cp* id of rootheld.pv has
// its row here, and each passes.
func TestRootHeldCheckpointModelBindings(t *testing.T) {
	src, err := os.ReadFile("../../spec/proverif/rootheld.pv")
	check(t, err)
	var ids []string
	for _, m := range regexp.MustCompile(`BIND:(rh\.cp[a-z0-9.]*)`).FindAllSubmatch(src, -1) {
		if id := string(m[1]); !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	if rows := slices.Sorted(maps.Keys(checkpointBindings)); !slices.Equal(ids, rows) {
		t.Fatalf("rootheld.pv's checkpoint ids %v, rows %v", ids, rows)
	}
	for id, row := range checkpointBindings {
		t.Run(id, row)
	}
}

// cpBinding: o's verifier holds the log, the CRL of issuers #1 and no
// checkpoint; honest is the root's checkpoint naming both.
func cpBinding(t *testing.T) (o *testOrg, honest orglog.Checkpoint) {
	t.Helper()
	o, l, _ := cpOrg(t)
	check(t, o.ver.TakeIssuerCRL(o.issuersCRL(t, 1, t0, nil)))
	c, err := orglog.ParseCheckpoint(short(t, l, t0, big.NewInt(1)))
	check(t, err)
	return o, *c
}

// tampered is c with change applied after it was signed (its sig kept).
func tampered(t *testing.T, c orglog.Checkpoint, change func(*orglog.Checkpoint)) []byte {
	t.Helper()
	change(&c)
	b, err := json.Marshal(&c)
	check(t, err)
	return b
}

// refusesTampered: the honest checkpoint is taken by a fresh copy of the
// organisation's verifier; the tampered one never.
func refusesTampered(t *testing.T, change func(*orglog.Checkpoint, *testOrg)) {
	t.Helper()
	o, c := cpBinding(t)
	if took, err := o.ver.TakeCheckpoint(tampered(t, c, func(c *orglog.Checkpoint) { change(c, o) }), t0); took || err == nil {
		t.Fatalf("a tampered checkpoint taken: %v %v", took, err)
	}
	if took, err := o.ver.TakeCheckpoint(c.Line(), t0); err != nil || !took {
		t.Fatalf("the honest checkpoint: %v %v", took, err)
	}
}

var checkpointBindings = map[string]func(t *testing.T){
	"rh.cpsigner": func(t *testing.T) {
		o, l, _ := cpOrg(t)
		line, err := orglog.SignCheckpoint(o.issKey, orglog.NewCheckpoint(l.log, nil, t0))
		check(t, err)
		if took, err := o.ver.TakeCheckpoint(line, t0); took || err == nil {
			t.Fatalf("the issuer key's checkpoint taken: %v %v", took, err)
		}
	},
	"rh.cporg": func(t *testing.T) {
		refusesTampered(t, func(c *orglog.Checkpoint, _ *testOrg) { c.Org = strings.Repeat("a", 64) })
	},
	"rh.cphead": func(t *testing.T) {
		refusesTampered(t, func(c *orglog.Checkpoint, o *testOrg) { // genesis: an entry the verifier holds, valid
			g, err := orglog.Parse(o.ml.log.Chain()[0])
			check(t, err)
			c.Head, c.N = g.ID(), 1
		})
	},
	"rh.cpiss": func(t *testing.T) { // the verifier holds #1: only the signature refuses #0
		refusesTampered(t, func(c *orglog.Checkpoint, _ *testOrg) { c.Issuers = "0" })
	},
	"rh.cpat": func(t *testing.T) {
		refusesTampered(t, func(c *orglog.Checkpoint, _ *testOrg) { c.At = t0.Add(time.Hour).UTC().Format(time.RFC3339) })
	},
	"rh.cplife": func(t *testing.T) {
		refusesTampered(t, func(c *orglog.Checkpoint, _ *testOrg) { c.Life *= 2 })
	},
}
