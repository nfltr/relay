// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"errors"
	"strings"
	"testing"

	"github.com/nfltr/relay/client/capaddr"
	"github.com/nfltr/relay/client/nf1"
)

// checkTarget: every refusal is an *Error CodeUsage, an accepted target
// is a NameTarget or AddressTarget, and a NameTarget reads back from
// String.
func checkTarget(t *testing.T, s string) {
	t.Helper()
	got, err := ParseTarget(s)
	switch {
	case err != nil && CodeOf(err) != CodeUsage:
		t.Fatalf("ParseTarget(%q): %v is not CodeUsage (%d)", s, err, CodeOf(err))
	case err != nil:
		return
	case got.Kind == AddressTarget:
		if got.Address.String() != s {
			t.Fatalf("ParseTarget(%q) address %q", s, got.Address)
		}
		return
	case got.Kind != NameTarget:
		t.Fatalf("ParseTarget(%q) kind %d", s, got.Kind)
	}
	if back, err := ParseTarget(got.String()); err != nil || back != got || got.String() != s {
		t.Fatalf("ParseTarget(%q).String() = %q reads back %+v, %v", s, got.String(), back, err)
	}
}

func mintAddress(t testing.TB, relay string) string {
	l, _, err := nf1.Mint(relay)
	if err != nil {
		t.Fatal(err)
	}
	return l.Address().String()
}

// typo changes an address's last character (nfltr connectcli's typo).
func typo(addr string) string {
	last := "a"
	if strings.HasSuffix(addr, last) {
		last = "b"
	}
	return addr[:len(addr)-1] + last
}

// TestParseTarget: <machine>/<service> and an nf1 address, nothing else.
func TestParseTarget(t *testing.T) {
	addr := mintAddress(t, "relay.test:8443")
	for _, tc := range []struct {
		s    string
		want Target // zero: refused
	}{
		{"home/db", Target{Kind: NameTarget, Where: "home", Service: "db"}},
		{"web-1/web-2", Target{Kind: NameTarget, Where: "web-1", Service: "web-2"}},
		{"m7f3a91c2/pg", Target{Kind: NameTarget, Where: "m7f3a91c2", Service: "pg"}},
		{"nf1-box/db", Target{Kind: NameTarget, Where: "nf1-box", Service: "db"}},
		{"", Target{}},
		{"home", Target{}},
		{"my-db", Target{}},
		{"home/5432", Target{}},
		{"home/", Target{}},
		{"/db", Target{}},
		{"home/db/x", Target{}},
		{"home/DB", Target{}},
		{"Home/db", Target{}},
		{"ho me/db", Target{}},
		{"home/../db", Target{}},
		{"-home/db", Target{}},
		{"home_1/db", Target{}},
		{"nf1", Target{}},
		{"nf1x", Target{}},
		{typo(addr), Target{}},
		{addr + "/db", Target{}},
		{"x." + addr + "/db", Target{}},
		{typo(addr) + "/db", Target{}},
		{"db@" + addr, Target{}},
	} {
		got, err := ParseTarget(tc.s)
		if tc.want == (Target{}) {
			if err == nil {
				t.Errorf("ParseTarget(%.24q) = %+v, want a usage error", tc.s, got)
			}
		} else if err != nil || got != tc.want {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", tc.s, got, err, tc.want)
		}
		checkTarget(t, tc.s)
	}
	got, err := ParseTarget(addr)
	if err != nil || got.Kind != AddressTarget || got.Address.String() != addr || got.Address.Relay != "relay.test:8443" {
		t.Fatalf("ParseTarget(nf1...) = %+v, %v", got, err)
	}
	checkTarget(t, addr)
}

// TestParseTargetRefusesOldForms: <agent>/<service> with an agent name
// beyond a label, <machine>.<agent>/<service>, <ref>/<service> and
// <service>@<group> are usage errors naming the current forms.
func TestParseTargetRefusesOldForms(t *testing.T) {
	for _, s := range []string{
		"web-1.db/pg", "alice.home/web-2", "a.b.c/db", "Home_1:x/db", "m7f3a91c2-db:x/pg",
		"pg@db", "pg@db/x", "db/pg@x", "PG@db",
	} {
		_, err := ParseTarget(s)
		if e, ok := errors.AsType[*Error](err); !ok || e.Code != CodeUsage || !strings.Contains(e.Message, "<machine>/<service>") || !strings.Contains(e.Message, "nf1") {
			t.Errorf("ParseTarget(%q) = %v, want a usage error naming <machine>/<service> and nf1", s, err)
		}
	}
}

// TestTargetNeverPrintsTheSecret: an address's text is in neither
// String nor any error, in any form it is given in.
func TestTargetNeverPrintsTheSecret(t *testing.T) {
	addr := mintAddress(t, "relay.test")
	secret := addr[len(capaddr.Prefix)+20:] // past the relay's bytes
	for _, s := range []string{
		addr, typo(addr), addr[:len(addr)-5], addr + "/db", addr + "@db", "db@" + addr,
		"x." + addr + "/db", addr + "/DB", "ho me/" + addr, addr + "x", strings.ToUpper(addr) + "/db",
	} {
		got, err := ParseTarget(s)
		if err == nil && strings.Contains(strings.ToLower(got.String()), secret) {
			t.Errorf("String of %.24q... holds the address: %q", s, got.String())
		}
		if err != nil && strings.Contains(strings.ToLower(err.Error()), secret) {
			t.Errorf("error of %.24q... holds the address: %q", s, err.Error())
		}
	}
	got, _ := ParseTarget(addr)
	if s := got.String(); !strings.HasPrefix(s, "nf1:") || !strings.HasSuffix(s, "@relay.test") || len(s) != len("nf1:01234567@relay.test") {
		t.Fatalf("String = %q, want nf1:<rid prefix>@relay.test", s)
	}
}

// TestParseTargetIsOffline: a pasted address is read without a lookup
// (its relay is a name nobody resolves).
func TestParseTargetIsOffline(t *testing.T) {
	addr := mintAddress(t, "relay.invalid")
	if got, err := ParseTarget(addr); err != nil || got.Address.Relay != "relay.invalid" {
		t.Fatalf("ParseTarget = %+v, %v", got, err)
	}
}
