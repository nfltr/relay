// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// A machine's side of the head exchange of member sessions (relay
// client/orggossip): its head, the entries a peer may lack, and
// the taking and keeping of what a peer sent.

import (
	"bytes"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/nfltr/relay/client/orggossip"
	"github.com/nfltr/relay/client/orglog"
)

// gossipOf is the Gossip of a verifier, the CRL of issuers held and its
// checkpoint.
func (v *Verifier) gossipOf(issuers []byte) orggossip.Gossip {
	v.mu.Lock()
	defer v.mu.Unlock()
	g := orggossip.Gossip{Issuers: issuers}
	if v.log != nil {
		g.Head, g.N = v.log.Head()
		g.Org = v.log.Org()
	}
	if v.cp != nil {
		g.Checkpoint = v.cp.Line()
	}
	for _, k := range slices.Sorted(maps.Keys(v.revLines)) {
		if len(g.Revokes) == orggossip.MaxGossipRevokes {
			break
		}
		g.Revokes = append(g.Revokes, v.revLines[k])
	}
	return g
}

// GossipLines are the entries of v's log a peer at head (id, n) may lack:
// none when it is v's head; else those at or above the lower of the two
// heads' n, lowest first (prefixes before what they carry), at most
// orggossip.MaxGossipEntries.
func (v *Verifier) GossipLines(head string, n uint64) [][]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return nil
	}
	h, mine := v.log.Head()
	if h == head {
		return nil
	}
	from := min(n, mine)
	type at struct {
		n    uint64
		line []byte
	}
	var es []at
	for _, line := range v.log.Lines() {
		if e, err := orglog.Parse(line); err == nil && e.N >= from {
			es = append(es, at{e.N, line})
		}
	}
	slices.SortStableFunc(es, func(a, b at) int { return int(a.n) - int(b.n) }) // #nosec G115 -- entry positions are small
	out := make([][]byte, 0, min(len(es), orggossip.MaxGossipEntries))
	for _, e := range es[:min(len(es), orggossip.MaxGossipEntries)] {
		out = append(out, e.line)
	}
	return out
}

// takePeerLog merges a peer's lines: as TakeLog, except that lines it
// cannot pin leave v as it was (a peer's lines never make a machine with
// no log fail closed: only its own log.jsonl does).
func (v *Verifier) takePeerLog(lines [][]byte) (changed bool, err error) {
	v.mu.Lock()
	if v.log == nil {
		l, err := v.pinLog(lines)
		if err != nil {
			v.mu.Unlock()
			return false, err
		}
		v.log = l
		v.mu.Unlock()
		return true, nil
	}
	v.mu.Unlock()
	return v.TakeLog(lines)
}

// TakeGossip takes a peer's entries, CRL of issuers and checkpoint
// (Verifier.TakeLog, TakeIssuerCRL, TakeCheckpoint: only what the root or
// an admin signed counts), keeps what it took (KeepGossip) and signals
// Changed, so open sessions are checked again.
func (m *Identity) TakeGossip(lines [][]byte, issuers, checkpoint []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	logFile, newIssuers, changed, err := KeepGossip(m.dir, m.ver, lines, issuers, m.issuers, checkpoint, time.Now())
	if logFile != nil {
		m.logFile = logFile
	}
	if newIssuers {
		m.issuers = issuers
	}
	if changed {
		m.signal()
	}
	return changed, err
}

// Gossip is m's head and CRL of issuers (ExchangeHeads).
func (m *Identity) Gossip() orggossip.Gossip {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ver.gossipOf(m.issuers)
}

// GossipLines is Verifier.GossipLines of m's verifier.
func (m *Identity) GossipLines(head string, n uint64) [][]byte { return m.ver.GossipLines(head, n) }

// Gossip is v's head and the CRL of issuers held (issuers: the bytes the
// caller took; ExchangeHeads).
func (v *Verifier) Gossip(issuers []byte) orggossip.Gossip { return v.gossipOf(issuers) }

// KeepGossip takes a peer's lines, CRL of issuers and checkpoint into v,
// in that order (a checkpoint is taken only when v holds what it names),
// and writes what it took to dir (LogFile: every entry v holds;
// IssuersFile; CheckpointFile), for a machine identity's TakeGossip (held:
// the CRL of issuers it took last). It returns the log file's new bytes
// (nil: unchanged).
func KeepGossip(dir string, v *Verifier, lines [][]byte, issuers, held, checkpoint []byte, now time.Time) (logFile []byte, newIssuers, changed bool, err error) {
	var errs []error
	if len(lines) > 0 {
		took, err := v.takePeerLog(lines)
		errs = append(errs, err)
		if took {
			logFile = append(bytes.Join(v.LogLines(), []byte("\n")), '\n')
			errs = append(errs, writeFile(filepath.Join(dir, LogFile), logFile))
			changed = true
		}
	}
	if issuers != nil && !bytes.Equal(issuers, held) && v.TakeIssuerCRL(issuers) == nil {
		errs = append(errs, writeFile(filepath.Join(dir, IssuersFile), issuers))
		newIssuers, changed = true, true
	}
	if checkpoint != nil {
		if took, _ := v.TakeCheckpoint(checkpoint, now); took { // a peer's refused one changes nothing
			errs = append(errs, writeFile(filepath.Join(dir, CheckpointFile), checkpoint))
			changed = true
		}
	}
	return logFile, newIssuers, changed, errors.Join(errs...)
}
