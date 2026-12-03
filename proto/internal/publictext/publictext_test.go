// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package publictext checks that this repository's tracked text cites
// nothing private: a maintainer's process (lane IDs, review rounds), a
// design record or repository that is not public, or an internal host.
// Each comment states its own reason instead.
package publictext

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Patterns are spelled so this file does not match itself.
var markers = []struct {
	class string
	re    *regexp.Regexp
}{
	{"lane ID", regexp.MustCompile(`\b[Ll]an[e] [A-Z0-9]{3,}\b|\b[Ll]an[e]s? [A-Z]+[0-9]\w*`)},
	{"private repository", regexp.MustCompile(`relay-serve[r]|nfltr-privat[e]|nfltr/hoste[d]\b|nfltr/orc[h]\b|~/hoste[d]\b|(?:^|[^\w-])hoste[d]:[\w.]|\bhoste[d]'s\b|\bhoste[d] (?:checkout|report|repo(?:sitory)?)\b|\bin hoste[d]\b|(?:^|[^\w.-])hoste[d]/|\borc[h]'s\b|nfltr/androi[d]\b`)},
	{"credential", regexp.MustCompile(`(?i)\b(?:passwor[d]|passw[d]|secre[t]|api_ke[y])=[0-9a-f]{16,}\b`)},
	{"maintainer process", regexp.MustCompile(`\bFabl[e] review|\([Oo]wne[r],? 20[0-9]{2}-|\b[Oo]wne[r],? 20[0-9]{2}-[0-9]{2}-[0-9]{2}|\b[Rr]ounds? r[0-9]+\b|\b[Tt]he lea[d]\b(?:'s)?`)},
	{"internal host", regexp.MustCompile(`(?i)nfltr-buil[d]|canary-(?:linux|mac)\b|node-canar[y]|\blinux-[1]\b|\bfsn[1]\b|/User[s]/[b]/|/User[s]/lane[s]\b|/User[s]/Share[d]/nfltr|nfltr-evidenc[e]|ci-mac\.loc[k]|\bCI V[M]s?\b`)},
}

// A design record by path or by its dated name; one this repository
// tracks is public and may be cited.
var record = regexp.MustCompile(`docs/decision[s]/[\w.-]+|\b[a-z][a-z0-9]*(?:-[a-z0-9]+)*-20[0-9]{2}-[0-9]{2}-[0-9]{2}\b`)

// keys holds a lower-case word every marker contains: a line without one
// skips the regular expressions (a -race run of them over every line
// took over a minute).
var keys = []string{"lan" + "e", "relay-serv", "nfltr-priv", "hoste", "orc" + "h", "androi",
	"passw", "secre", "api_ke", "fabl", "owne", "roun", "the lea",
	"nfltr-buil", "canar", "linux-", "fsn", "/user" + "s/", "nfltr-evid", "ci-mac", "ci v" + "m",
	"docs/decision", "-20"}

func scan(text string, tracked func(string) bool) []string {
	var hits []string
	for i, line := range strings.Split(text, "\n") {
		lower := strings.ToLower(line)
		if !slices.ContainsFunc(keys, func(k string) bool { return strings.Contains(lower, k) }) {
			continue
		}
		for _, m := range markers {
			if s := m.re.FindString(line); s != "" {
				if m.class == "credential" {
					s = "(a value, not printed)"
				}
				hits = append(hits, fmt.Sprintf("%d: %s: %s", i+1, m.class, s))
			}
		}
		for _, s := range record.FindAllString(line, -1) {
			if !tracked(strings.TrimPrefix(s, "docs/decisions/")) {
				hits = append(hits, fmt.Sprintf("%d: design record: %s", i+1, s))
			}
		}
	}
	return hits
}

// TestPublicText scans every tracked file outside vendor/.
func TestPublicText(t *testing.T) {
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skip("not in a git checkout")
	}
	root := strings.TrimSpace(string(top))
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output() // #nosec G204 -- fixed git command; root is git's own output
	if err != nil {
		t.Fatal("git ls-files:", err)
	}
	files := strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
	tracked := func(name string) bool {
		for _, f := range files {
			if strings.Contains(f, name) {
				return true
			}
		}
		return false
	}
	for _, f := range files {
		if strings.HasPrefix(f, "vendor/") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, f)) // #nosec G304 -- a file git ls-files lists
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			continue
		}
		for _, h := range scan(string(raw), tracked) {
			t.Errorf("%s:%s (state the reason in the text instead)", f, h)
		}
	}
}

// TestScanCatchesEachClass plants one row per class; rows are built by
// concatenation so this file does not match itself.
func TestScanCatchesEachClass(t *testing.T) {
	none := func(string) bool { return false }
	for _, row := range []string{
		"// (lan" + "e ABC)",
		"the relay-serv" + "er checks it",
		"see nfltr/hoste" + "d for the runner",
		"password=" + strings.Repeat("ab", 10),
		"nfltr docs/decision" + "s/x.md",
		"spec x-y-" + "2026-01-02 step 3",
		"(own" + "er 2026-01-02)",
		"found in roun" + "d r12",
		"ran on the CI V" + "M",
	} {
		if len(scan(row, none)) == 0 {
			t.Errorf("no hit for %q", row)
		}
	}
	for _, row := range []string{"a laneway", "relay server", "a hosted relay", "rounds of retries", "the leading byte", "docs/" + "decisions/kept.md"} {
		if h := scan(row, func(s string) bool { return s == "kept.md" }); len(h) != 0 {
			t.Errorf("false hit for %q: %v", row, h)
		}
	}
}
