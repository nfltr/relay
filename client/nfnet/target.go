// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package nfnet dials and serves sessions by identity through a relay (nfltr
// docs/decisions/p2p-sdk-2026-11-14.md): a Dialer opens sessions to the
// targets of ParseTarget's grammar (a service by name, <machine>/<service>,
// or an nf1 address) as Conns, plain or end-to-end encrypted in
// organisation mode, relayed or on a direct path; its failures are typed
// by the connect sidecar's exit table (Error, Code, CodeOf). Listen
// follows.
package nfnet

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/nfltr/relay/client/capaddr"
	"github.com/nfltr/relay/proto/wire/agentservices"
)

// TargetKind is which form a Target is. ParseTarget returns NameTarget
// or AddressTarget; AgentTarget, MachineTarget and GroupTarget are built
// as structs by a caller that resolved the name itself.
type TargetKind int

const (
	// AgentTarget is an agent's service, the agent named by Agent.
	AgentTarget TargetKind = iota + 1
	// MachineTarget is the service of agent Agent of machine Machine.
	MachineTarget
	// GroupTarget is one instance of the service Service an organisation
	// group Group publishes.
	GroupTarget
	// AddressTarget is a capability address nf1...
	AddressTarget
	// NameTarget is <machine>/<service> (nfltr's dial name), which the
	// relay resolves at the open (pb.TCPData.Name): a machine of the
	// account, else an organisation group. Its session checks the server
	// by the form the server negotiates (BIND:org.open).
	NameTarget
)

// Target is a target (nfltr docs/decisions/cli-cat-2026-11-12.md section
// 2). Where is set for NameTarget, Address for AddressTarget, Agent for
// AgentTarget and MachineTarget, Machine for MachineTarget, Group for
// GroupTarget.
type Target struct {
	Kind    TargetKind
	Machine string
	Agent   string
	Service string
	Group   string
	Address capaddr.Address
	Where   string

	datagram bool // a DialDatagram's: the service's udp kind
}

// session is the open's target_addr: the service, or its datagram kind.
func (t Target) session() string {
	if t.datagram {
		return agentservices.DatagramTarget(t.Service)
	}
	return t.Service
}

// usageForms names the two forms in a usage error.
const usageForms = "want one target: <machine>/<service> or an nf1... address"

// ParseTarget reads a target offline (no DNS): a text starting with nf1
// with no / or @ is a capability address; <machine>/<service> is a
// NameTarget, both parts lowercase letters, digits and dashes (a DNS
// label; the service starting with a letter). Anything else is an *Error
// CodeUsage, and so is a text that holds an address (a token of nf1 and
// 40 or more letters and digits, any case) in another form: an address
// names one service, and its secret must not reach a relay as a name. So
// neither an error nor String ever holds an address's text.
func ParseTarget(s string) (Target, error) {
	if strings.HasPrefix(s, capaddr.Prefix) && !strings.ContainsAny(s, "/@") {
		a, err := capaddr.Parse(s)
		if err != nil {
			return Target{}, &Error{Code: CodeUsage, Message: "invalid capability address: " + err.Error(), Err: err}
		}
		return Target{Kind: AddressTarget, Address: a}, nil
	}
	if holdsAddress(s) {
		return Target{}, usage("a capability address names one service: give it alone, with no /<service> or @<group>")
	}
	where, svc, ok := strings.Cut(s, "/")
	switch {
	case !ok || strings.Contains(s, "@"):
		return Target{}, usage(usageForms)
	case !agentservices.ValidName(svc):
		return Target{}, usage(fmt.Sprintf("invalid service %q in %q (lowercase letters, digits and dashes, starting with a letter); %s", svc, s, usageForms))
	case !agentservices.ValidLabel(where):
		return Target{}, usage(fmt.Sprintf("invalid machine %q in %q (lowercase letters, digits and dashes); %s", where, s, usageForms))
	}
	return Target{Kind: NameTarget, Where: where, Service: svc}, nil
}

// String is the target's text (ParseTarget reads a NameTarget's back);
// for an AddressTarget "nf1:<rid prefix>@<relay>", never the address's
// text.
func (t Target) String() string {
	switch t.Kind {
	case AddressTarget:
		return "nf1:" + hex.EncodeToString(t.Address.RID[:4]) + "@" + t.Address.Relay
	case GroupTarget:
		return t.Service + "@" + t.Group
	case MachineTarget:
		return t.Machine + "." + t.Agent + "/" + t.Service
	case AgentTarget:
		return t.Agent + "/" + t.Service
	case NameTarget:
		return t.Where + "/" + t.Service
	}
	return ""
}

func usage(msg string) *Error { return &Error{Code: CodeUsage, Message: msg} }

// tokens are s's maximal runs of letters and digits, the alphabet of an
// address's text (capaddr.Prefix and base32, in either case: a decoder
// may not care).
func tokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
}

// minAddress is far below the shortest address text (143 characters, a
// one-byte relay): a token of nf1 and this many characters is taken for
// an address, maybe mistyped or cut short.
const minAddress = 40

func looksLikeAddress(tok string) bool {
	return len(tok) >= minAddress && strings.EqualFold(tok[:len(capaddr.Prefix)], capaddr.Prefix)
}

// holdsAddress: s embeds what may be an address's text.
func holdsAddress(s string) bool {
	return slices.ContainsFunc(tokens(s), looksLikeAddress)
}
