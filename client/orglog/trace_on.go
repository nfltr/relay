// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build relaytrace

package orglog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
)

// Trace mode (go test -tags relaytrace, ROOTHELDTRACE=<dir>) appends one
// JSON line per step of a log (a merge that added an entry, an append) to
// <dir>/<pid>-<log>.ndjson; scripts/spec-rootheld.sh traces checks each
// file with spec/rootheld/TraceMemberLog.tla. A line is the log's whole
// view in MemberLog.tla's terms: every entry held as <<prefix, item>>, the
// same entries by entry id (the fork choice's tie-break), the chosen chain
// and the keys it admits. Names are the spec's, by role: the genesis root
// r0, a rotate's root r1, a recovery key rec, admin keys a1.., machine
// keys k1.., one-shot keys j1.., any other signer iss; an op the spec
// abstracts (person-add, person-remove, machine-move, approvers) is an
// item of the same signer authority on a subject of its own, p<n>.
var (
	traceMu   sync.Mutex
	traceLogs = map[*Log]int{}
)

type traceItem struct {
	Op   string `json:"op"`
	Subj string `json:"subj"`
	By   string `json:"by"`
}

type traceEntry struct {
	Log []traceItem `json:"log"`
	It  traceItem   `json:"it"`
}

func trace(l *Log, ev string, e *Entry) {
	dir := os.Getenv("ROOTHELDTRACE")
	if dir == "" {
		return
	}
	if e.Op == OpGenesis {
		ev = "genesis" // the spec's empty prefix: its Init
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	n, ok := traceLogs[l]
	if !ok {
		n = len(traceLogs) + 1
		traceLogs[l] = n
	}
	b, err := json.Marshal(traceLine(l, ev))
	if err != nil {
		panic(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(os.Getpid())+"-"+strconv.Itoa(n)+".ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

func traceLine(l *Log, ev string) map[string]any {
	es := l.sorted()
	names := traceNames(es)
	items := map[string]traceItem{}
	for i, e := range es {
		items[e.id] = traceItemOf(e, names, i)
	}
	entry := func(e *Entry) traceEntry {
		te := traceEntry{It: items[e.id], Log: []traceItem{}}
		var pre []traceItem
		p := l.entries[e.Prev]
		for k := e.N - 1; k >= 2; k-- {
			if p == nil || p.N != k {
				// an ancestor not held: an item no verifier holds
				pre = append(pre, traceItem{"gap", "g" + strconv.FormatUint(k, 10), "iss"})
				continue
			}
			pre = append(pre, items[p.id])
			p = l.entries[p.Prev]
		}
		slices.Reverse(pre)
		te.Log = append(te.Log, pre...)
		return te
	}
	var seen, order []traceEntry
	for _, e := range es {
		if e.Op == OpGenesis {
			continue // the spec's empty prefix
		}
		seen = append(seen, entry(e))
	}
	byID := slices.Clone(es)
	slices.SortFunc(byID, func(a, b *Entry) int { return compare(a.id, b.id) })
	for _, e := range byID {
		if e.Op != OpGenesis {
			order = append(order, entry(e))
		}
	}
	chain := []traceItem{}
	res := l.result()
	for _, e := range res.chain[min(1, len(res.chain)):] {
		chain = append(chain, items[e.id])
	}
	admit := []string{}
	for k := range res.state.Machines {
		if _, ok := res.state.Admits(k); ok {
			admit = append(admit, names.machine[k])
		}
	}
	slices.Sort(admit)
	if seen == nil {
		seen, order = []traceEntry{}, []traceEntry{}
	}
	return map[string]any{"ev": ev, "seen": seen, "order": order, "copy": chain, "admit": admit}
}

type nameTable struct {
	signer, machine, admin, oneShot map[string]string
}

// traceNames names every key the entries bind, by role, in (n, id) order.
func traceNames(es []*Entry) nameTable {
	t := nameTable{map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}}
	name := func(m map[string]string, prefix, key string) {
		if _, ok := m[key]; !ok {
			m[key] = prefix + strconv.Itoa(len(m)+1)
		}
	}
	for _, e := range es {
		var b struct {
			Key, Root string
			Recovery  []string
		}
		_ = json.Unmarshal(e.Body, &b)
		switch e.Op {
		case OpGenesis:
			t.signer[e.By] = "r0"
			for _, r := range b.Recovery {
				if _, id, err := decodeKey(r); err == nil {
					t.signer[id] = "rec"
				}
			}
		case OpRotate:
			if _, id, err := decodeKey(b.Root); err == nil {
				t.signer[id] = "r1"
			}
		case OpDelegate:
			if _, id, err := decodeKey(b.Key); err == nil {
				name(t.admin, "a", id)
			}
		case OpMachineAdd, OpJoin, OpRedeem:
			if _, id, err := decodeKey(b.Key); err == nil {
				name(t.machine, "k", id)
			}
		case OpInvite, OpCode:
			if _, id, err := decodeKey(b.Key); err == nil {
				name(t.oneShot, "j", id)
			}
		}
	}
	return t
}

func (t nameTable) by(id string) string {
	for _, m := range []map[string]string{t.signer, t.admin, t.oneShot, t.machine} {
		if n, ok := m[id]; ok {
			return n
		}
	}
	return "iss"
}

func traceItemOf(e *Entry, t nameTable, i int) traceItem {
	var b struct{ Key, Root string }
	_ = json.Unmarshal(e.Body, &b)
	keyName := func(m map[string]string) string {
		id := b.Key
		if _, kid, err := decodeKey(b.Key); err == nil {
			id = kid
		}
		if n, ok := m[id]; ok {
			return n
		}
		return "k0" // a key the log never bound
	}
	by := t.by(e.By)
	p := fmt.Sprintf("p%d", i+1)
	switch e.Op {
	case OpMachineAdd:
		return traceItem{"add", keyName(t.machine), by}
	case OpJoin, OpRedeem:
		return traceItem{"use", keyName(t.machine), by}
	case OpMachineRemove:
		return traceItem{"rm", keyName(t.machine), by}
	case OpDelegate:
		return traceItem{"dlg", keyName(t.admin), by}
	case OpUndelegate:
		return traceItem{"undlg", keyName(t.admin), by}
	case OpInvite, OpCode:
		return traceItem{"inv", keyName(t.oneShot), by}
	case OpRotate:
		return traceItem{"rot", "r1", by}
	case OpPersonAdd, OpPersonRemove:
		return traceItem{"rm", p, by} // the root or an admin
	case OpMachineMove, OpApprovers, OpApproverKey, OpApproverKeyRemove:
		return traceItem{"undlg", p, by} // the root
	}
	return traceItem{e.Op, p, by} // genesis, or no spec action: rejected
}
