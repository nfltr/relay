// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build relaytrace

package agent

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// The Birthday trace (go test -tags relaytrace, RELAYTRACE=<dir>): one
// spray's steps of relay spec/Birthday.tla, both ends' in one file, named
// by the exchange's probe tag, birthday-<pid>-<tag>.ndjson: the tests run
// client and agent in one process, so the lines are in the order the
// steps were taken (one lock). The hard side logs Start (its auxiliary
// sockets' ports), Arrive (a probe read), Answer (the address the easy
// side learns), CloseAux; the easy side Spray (peer: the probe went to the
// offered address; n and rate: its bounds), Tick; the side whose dial
// comes up Win; the agent, at the exchange's end, Return. Checked by
// spec/TraceBirthday.tla (scripts/spec.sh btraces).
var birthdayTraces = struct {
	sync.Mutex
	files map[string]*birthdayFile
}{files: map[string]*birthdayFile{}}

type birthdayFile struct {
	f    *os.File
	refs int
}

type birthdayTrace struct {
	key    string
	target netip.Addr
}

func traceBirthday(tag []byte, _ string, target netip.Addr) birthdayTrace {
	dir := os.Getenv("RELAYTRACE")
	if dir == "" {
		return birthdayTrace{}
	}
	key := hex.EncodeToString(tag[:min(len(tag), 6)])
	birthdayTraces.Lock()
	defer birthdayTraces.Unlock()
	bf := birthdayTraces.files[key]
	if bf == nil {
		name := fmt.Sprintf("birthday-%s-%s.ndjson", strconv.Itoa(os.Getpid()), key)
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the tester's RELAYTRACE
		if err != nil {
			panic(err)
		}
		bf = &birthdayFile{f: f}
		birthdayTraces.files[key] = bf
	}
	bf.refs++
	return birthdayTrace{key: key, target: target}
}

func (t birthdayTrace) line(m map[string]any) {
	if t.key == "" {
		return
	}
	birthdayTraces.Lock()
	defer birthdayTraces.Unlock()
	bf := birthdayTraces.files[t.key]
	if bf == nil {
		return
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	if _, err := bf.f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

func (t birthdayTrace) start(ports []int) { t.line(map[string]any{"ev": "Start", "ports": ports}) }
func (t birthdayTrace) spray(ip string, p, n, rate int) {
	a, err := netip.ParseAddr(ip)
	t.line(map[string]any{"ev": "Spray", "peer": err == nil && a == t.target, "p": p, "n": n, "rate": rate})
}
func (t birthdayTrace) tick()          { t.line(map[string]any{"ev": "Tick"}) }
func (t birthdayTrace) arrive(p int)   { t.line(map[string]any{"ev": "Arrive", "p": p}) }
func (t birthdayTrace) learn(p int)    { t.line(map[string]any{"ev": "Answer", "p": p}) }
func (t birthdayTrace) win(p int)      { t.line(map[string]any{"ev": "Win", "p": p}) }
func (t birthdayTrace) closeAux(p int) { t.line(map[string]any{"ev": "CloseAux", "p": p}) }
func (t birthdayTrace) ret()           { t.line(map[string]any{"ev": "Return"}) }

func (t birthdayTrace) end() {
	if t.key == "" {
		return
	}
	birthdayTraces.Lock()
	defer birthdayTraces.Unlock()
	bf := birthdayTraces.files[t.key]
	if bf == nil {
		return
	}
	if bf.refs--; bf.refs == 0 {
		_ = bf.f.Close()
		delete(birthdayTraces.files, t.key)
	}
}
