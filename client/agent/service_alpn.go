// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/nfltr/relay/client/orggossip"
	"slices"
	"strings"

	"github.com/nfltr/relay/proto/wire/agentservices"
)

// The service a session of organisation mode reaches is bound in its TLS,
// as one ALPN protocol (spec/proverif/e2ee_tcp.pv queries 30-35; nfltr
// docs/decisions/service-discovery-2026-11-12.md section 4). The machine
// certificate names the machine, which all its agents and services share:
// without the binding a relay routes web/pg to web's vault. The client
// offers the protocol naming what it dialled (MachineALPN, GroupALPN) and
// requires it negotiated (BindServiceTLS); the agent accepts only the
// protocol of the service the session was routed to, for a group only one
// it publishes that service under (Service.Group) and its certificate's OU
// holds, else the handshake ends (no_application_protocol). ALPN is in the
// ClientHello and the agent's choice in EncryptedExtensions, both under
// the handshake's transcript: a relay that changes either fails it. No
// protocol, no session: a client that offers none is refused.

// ServiceALPNPrefix starts every stream service's protocol, and
// DatagramALPNPrefix every datagram (udp) service's: the protocol carries
// the kind, and the agent accepts only its service's (BIND:org.kind;
// e2ee_tcp.pv mutant agent-ignores-kind).
const (
	ServiceALPNPrefix  = "nfltr-svc/"
	DatagramALPNPrefix = "nfltr-dg/"
)

// DatagramALPN is proto (MachineALPN, GroupALPN) for a datagram service:
// its prefix DatagramALPNPrefix.
func DatagramALPN(proto string) string {
	return DatagramALPNPrefix + strings.TrimPrefix(proto, ServiceALPNPrefix)
}

// MachineALPN is the protocol a client offers for a machine dial of
// service on agent, as the client names it: "<agent>" or
// "<machine>.<agent>" (another account machine's agent); the protocol
// names the agent part, nfltr-svc/<agent>/<service> (BIND:org.service).
func MachineALPN(agent, service string) string {
	return ServiceALPNPrefix + alpnAgent(agent) + "/" + service
}

// GroupALPN is the protocol a client offers for a group dial,
// <service>@<group>: nfltr-svc/<service>@<group> (BIND:org.service).
func GroupALPN(service, group string) string {
	return ServiceALPNPrefix + service + "@" + group
}

// alpnAgent is the agent part of an agent as dialled.
func alpnAgent(agent string) string {
	if _, a, ok := strings.Cut(agent, "."); ok {
		return a
	}
	return agent
}

// ErrServiceNotNegotiated: the session's server did not negotiate the
// service protocol the client offered (another service, or none). The
// session is refused.
var ErrServiceNotNegotiated = errors.New("e2ee: the server did not negotiate the service dialled")

// BindServiceTLS makes cfg, a client's TLS of organisation mode, offer
// proto (MachineALPN, GroupALPN) as its only ALPN protocol and fail the
// handshake unless the server negotiated it, after cfg's own
// VerifyConnection (BIND:org.service; e2ee_tcp.pv mutant
// client-no-alpn-check). The checks of the server's certificate (chain,
// name or, for a group dial, OU, NotAfter, CRL) stay cfg's.
func BindServiceTLS(cfg *tls.Config, proto string) {
	cfg.NextProtos = []string{proto}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		return checkNegotiated(cs, proto)
	}
}

// BindServiceTLSGossip is BindServiceTLS offering proto with
// orgid's GossipALPNSuffix first (the session's head exchange, root-held
// membership): the server negotiates either, the same service.
func BindServiceTLSGossip(cfg *tls.Config, proto string) {
	BindServiceTLS(cfg, proto)
	cfg.NextProtos = []string{proto + orggossip.GossipALPNSuffix, proto}
}

// BindNameTLS is BindServiceTLS for an open by name, <where>/<service>
// (BIND:org.open): cfg offers each of protos (the machine form and the
// group form, MachineALPN(where, service) and GroupALPN(service, where)),
// with GossipALPNSuffix first when gossip, and fails the handshake unless
// the server negotiated one of them, after cfg's own VerifyConnection,
// which checks the server by the form negotiated.
func BindNameTLS(cfg *tls.Config, protos []string, gossip bool) {
	cfg.NextProtos = nil
	for _, p := range protos {
		if gossip {
			cfg.NextProtos = append(cfg.NextProtos, p+orggossip.GossipALPNSuffix)
		}
		cfg.NextProtos = append(cfg.NextProtos, p)
	}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		for _, p := range protos {
			if checkNegotiated(cs, p) == nil {
				return nil
			}
		}
		return fmt.Errorf("%w: offered %q, negotiated %q", ErrServiceNotNegotiated, protos, cs.NegotiatedProtocol)
	}
}

// checkNegotiated is the client's check: the negotiated protocol is the
// offer (with or without the head exchange's suffix).

func checkNegotiated(cs tls.ConnectionState, proto string) error {
	if cs.NegotiatedProtocol != proto && cs.NegotiatedProtocol != proto+orggossip.GossipALPNSuffix {
		return fmt.Errorf("%w: offered %q, negotiated %q", ErrServiceNotNegotiated, proto, cs.NegotiatedProtocol)
	}
	return nil
}

// serviceBind is what an agent's session of organisation mode accepts:
// the agent's name, the service the session was routed to (the open's
// target's name), the group that service is published under ("": none),
// and its kind (datagram: udp).
type serviceBind struct {
	agent, service, group string
	datagram              bool
}

// protos are the protocols the agent accepts for b with cert, its
// machine certificate for the session: the machine dial of itself and the
// service, and the service under a group of cert's OU (BIND:org.group)
// that it is published under (BIND:org.publish; e2ee_tcp.pv mutants
// agent-no-alpn-check, agent-no-publish-check).
func (b serviceBind) protos(cert *tls.Certificate) []string {
	p := []string{MachineALPN(b.agent, b.service)}
	// The machine form also by cert's own machine name: the relay that
	// resolves <machine>/<service> at the open picks the agent, and the
	// client names the machine (BIND:org.open; lane CATOPEN3).
	if m := certMachine(cert); m != "" && m != alpnAgent(b.agent) {
		p = append(p, MachineALPN(m, b.service))
	}
	for _, g := range certGroups(cert) {
		if g != "" && g == b.group {
			p = append(p, GroupALPN(b.service, g))
		}
	}
	if b.datagram {
		for i := range p {
			p[i] = DatagramALPN(p[i])
		}
	}
	return p
}

// certGroups is cert's leaf's OU: the organisation groups the issuer
// certified; none when the leaf does not parse.
func certGroups(cert *tls.Certificate) []string {
	if leaf := certLeaf(cert); leaf != nil {
		return leaf.Subject.OrganizationalUnit
	}
	return nil
}

// certMachine is cert's leaf's machine name (its CN), "" when the leaf
// does not parse.
func certMachine(cert *tls.Certificate) string {
	if leaf := certLeaf(cert); leaf != nil {
		return leaf.Subject.CommonName
	}
	return ""
}

func certLeaf(cert *tls.Certificate) *x509.Certificate {
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	return leaf
}

// checkPublish: a service published under a group needs organisation
// mode and a certificate whose OU holds the group (the agent refuses to
// start one it lacks; BIND:org.publish).
func checkPublish(s Service) error {
	if s.Group == "" {
		return nil
	}
	if !agentservices.ValidLabel(s.Group) {
		return fmt.Errorf("service %q: invalid group %q (a lowercase DNS label)", s.Name, s.Group)
	}
	if s.Org == nil {
		return fmt.Errorf("service %q: group %q needs organisation mode", s.Name, s.Group)
	}
	cert, err := s.Org.Certificate()
	if err != nil {
		return fmt.Errorf("service %q: group %q: this machine's certificate: %w", s.Name, s.Group, err)
	}
	if !slices.Contains(certGroups(cert), s.Group) {
		return fmt.Errorf("service %q: group %q: this machine's certificate is not in it", s.Name, s.Group)
	}
	return nil
}
