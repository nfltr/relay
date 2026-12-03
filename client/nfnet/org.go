// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/nfltr/relay/client/orggossip"
	"net"
	"strings"
	"time"

	"github.com/nfltr/relay/client/agent"
	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/tlsend"
	"github.com/nfltr/relay/proto/pb"
)

// Organisation mode: TLS with the organisation's machine the target names
// (its certificate's chain, name and CRL), or for a group dial any machine
// of the group, never the relay's word for it (relay
// spec/proverif/e2ee_tcp.pv; mutant downgrade-plain: the relay's answer
// never changes the mode). Direct paths (nfltr
// docs/decisions/direct-paths-2026-11-11.md): a session that asks is
// framed for them from its first byte and moves to a QUIC connection
// straight to the agent's machine when one can be punched, back to the
// relay when it dies.

// orgSession puts c's end-to-end TLS on ls (framed for direct paths when
// direct asks); run, after the handshake, starts its moves. A machine that
// cannot make its direct paths opens the session relayed, and says so (a
// path event).
func (c *Conn) orgSession(d *Dialer, ls net.Conn, t Target, org *orgid.Identity, direct DirectMode) (run func()) {
	type doner interface{ Done() <-chan struct{} }
	raw, done := ls, ls.(doner).Done()
	run = func() {}
	if direct = sessionDirect(org, t, direct); direct != DirectOff {
		if dc, err := d.orgDirect(org); err != nil {
			c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_socket"})
		} else {
			c.ds = dc.Start(ls)
			raw, done = c.ds.Conn(), c.ds.Done()
			run = func() {
				// The machine the session's certificate names: the one
				// checked (a machine dial), or the relay's pick (a group dial).
				cs := c.tc.ConnectionState()
				if err := c.ds.Run(cs, directName(t, cs), cs.PeerCertificates[0].Subject.CommonName, t.session(), direct, c.onPath); err != nil {
					c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_exporter"})
				}
			}
		}
	}
	c.useOrgTLS(raw, t, org, done)
	return run
}

// useOrgTLS makes c the end-to-end TLS client to t on raw (orgTLS), ended
// with done.
func (c *Conn) useOrgTLS(raw net.Conn, t Target, org *orgid.Identity, done <-chan struct{}) {
	c.tc = tlsend.Client(raw, c.orgTLS(raw, t, org, done))
	c.s, c.done = c.tc, done
}

// orgTLS is the session's TLS client to t: the machine t names, or for a
// group dial (<service>@<group>) any machine of the group. Either way the
// session is bound to the service dialled by ALPN (agent.BindServiceTLS:
// BIND:org.service), which the server's certificate alone does not do (it
// names the machine, which serves every service on it). A session ends at
// its admission's end (orgid.Identity.Hold: the server certificate's NotAfter or the
// CRL's NextUpdate, or a change after which the check refuses it): raw is
// reset then (cutRaw), at both ends.
func (c *Conn) orgTLS(raw net.Conn, t Target, org *orgid.Identity, done <-chan struct{}) *tls.Config {
	changed := org.Changed() // before the check: a change after it is seen
	admitted := func(check func([]*x509.Certificate, time.Time) (time.Time, error)) func([]*x509.Certificate, time.Time) {
		return func(certs []*x509.Certificate, until time.Time) {
			go org.Hold(until, changed, func(now time.Time) (time.Time, error) { return check(certs, now) },
				func() { cutRaw(raw) }, done)
		}
	}
	if where := crossWhere(t); where != "" {
		if corg := org.CrossFor(where, t.Service, time.Now()); corg != "" {
			return c.crossTLS(raw, t, org, corg, where, done, changed)
		}
	}
	if t.Kind == NameTarget {
		return c.nameTLS(raw, t, org, done, changed)
	}
	var cfg *tls.Config
	if t.Kind == GroupTarget {
		cfg = org.GroupClientTLS(t.Group, admitted(func(certs []*x509.Certificate, now time.Time) (time.Time, error) {
			return org.CheckServerGroup(certs, t.Group, now)
		}))
		cfg.NextProtos = []string{agent.GroupALPN(t.Service, t.Group)}
		cfg.GetClientCertificate = org.ClientCertificate(t.Service, orgid.KindGroup+":"+t.Group) // a grant for it rides after the chain
	} else {
		name := orgServerName(t)
		cfg = org.ClientTLS(name, admitted(func(certs []*x509.Certificate, now time.Time) (time.Time, error) {
			return org.CheckServer(certs, name, now)
		}))
		cfg.NextProtos = []string{agent.MachineALPN(agentID(t), t.Service)}
		cfg.GetClientCertificate = org.ClientCertificate(t.Service, orgid.KindMachine+":"+name)
	}
	proto := cfg.NextProtos[0]
	if t.datagram {
		agent.BindServiceTLS(cfg, agent.DatagramALPN(proto)) // BIND:org.kind
	} else {
		agent.BindServiceTLSGossip(cfg, proto) // the head exchange (gossip), when the server speaks it
	}
	c.recordRefused(cfg, nil)
	return cfg
}

// nameTLS is orgTLS of an open by name, <where>/<service>
// (BIND:org.open): the relay resolved where to a machine or a group; the
// session offers both forms (nameProtos) and checks the server by the one
// it negotiates, the machine named where or any machine of group where,
// and presents the grant for that form. Only a server refused under the
// group form is named for the next pick's exclude (retryGroup): a
// machine's refusal is final.
func (c *Conn) nameTLS(raw net.Conn, t Target, org *orgid.Identity, done <-chan struct{}, changed <-chan struct{}) *tls.Config {
	machineP, groupP := nameProtos(t)
	isGroup := func(cs tls.ConnectionState) bool { return negotiated(cs) == groupP }
	group := false // the form negotiated: VerifyConnection runs before GetClientCertificate
	cfg := org.NameClientTLS(t.Where, isGroup, func(certs []*x509.Certificate, until time.Time, g bool) {
		group = g
		check := func(now time.Time) (time.Time, error) { return org.CheckServer(certs, t.Where, now) }
		if g {
			check = func(now time.Time) (time.Time, error) { return org.CheckServerGroup(certs, t.Where, now) }
		}
		go org.Hold(until, changed, check, func() { cutRaw(raw) }, done)
	})
	cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		kind := orgid.KindMachine
		if group {
			kind = orgid.KindGroup
		}
		return org.ClientCertificate(t.Service, kind+":"+t.Where)(cri)
	}
	agent.BindNameTLS(cfg, []string{machineP, groupP}, !t.datagram)
	c.recordRefused(cfg, isGroup)
	return cfg
}

// crossWhere is the machine a session to t reaches when it is another
// organisation's (a cross-organisation grant names one machine): the
// name of an open by name or a machine dial's, "" for a group dial.
func crossWhere(t Target) string {
	switch t.Kind {
	case NameTarget:
		return t.Where
	case GroupTarget:
		return ""
	}
	return orgServerName(t)
}

// crossOrgOf is the organisation id an open of t carries (pb.TCPData.Org):
// the customer's whose grant this machine holds for the machine and
// service t names (orgid.Identity.CrossFor), so the relay resolves the
// name in that organisation's account; "" for every other dial, which
// stays in this machine's own account (relay-server spec/Reach.tla
// CrossDialNamesOrg: a bare name is never another account's).
func crossOrgOf(org *orgid.Identity, t Target) string {
	where := crossWhere(t)
	if named := t.Kind == NameTarget; !named {
		where = "" // an agent's id is of this machine's own listing: its own account's
	}
	if org == nil || where == "" {
		return ""
	}
	return org.CrossFor(where, t.Service, time.Now())
}

// sessionDirect is the direct mode of a session to t asked with direct:
// DirectOff for a session into another account (crossOrgOf). The relay
// opens the direct paths' control session and a lost path's re-attach by
// the agent's id, which it gives no other account, so such a session was
// never direct, and after a cut (the customer's revoke: the relay resets
// it) its client waited out the detach bound, 30 s, on re-attaches the
// relay refuses. Unframed, its stream's end is its end.
func sessionDirect(org *orgid.Identity, t Target, direct DirectMode) DirectMode {
	if crossOrgOf(org, t) != "" {
		return DirectOff
	}
	return direct
}

// crossTLS is orgTLS of a session to machine where of the customer's
// organisation corg, on the cross-organisation grant this machine holds
// for it (orgid.Identity.CrossFor; nfltr vendor access): the server
// checked under corg's verifier, the grant presented, and the head
// exchange that carries this machine's organisation to the server
// (orggossip.ServeVendor), so the machine form of the service alone.
func (c *Conn) crossTLS(raw net.Conn, t Target, org *orgid.Identity, corg, where string, done, changed <-chan struct{}) *tls.Config {
	cfg := org.CrossClientTLS(corg, where, t.Service, func(certs []*x509.Certificate, until time.Time) {
		go org.Hold(until, changed, func(now time.Time) (time.Time, error) { return org.CrossCheckServer(corg, where, certs, now) },
			func() { cutRaw(raw) }, done)
	})
	proto := agent.MachineALPN(agentID(t), t.Service)
	if t.Kind == NameTarget {
		proto = agent.MachineALPN(t.Where, t.Service)
	}
	if t.datagram {
		agent.BindServiceTLS(cfg, agent.DatagramALPN(proto))
	} else {
		agent.BindServiceTLSGossip(cfg, proto)
	}
	c.recordRefused(cfg, nil)
	return cfg
}

// nameProtos are an open by name's two forms: MachineALPN(where, service)
// and GroupALPN(service, where), its datagram kind's for a datagram dial.
func nameProtos(t Target) (machine, group string) {
	machine, group = agent.MachineALPN(t.Where, t.Service), agent.GroupALPN(t.Service, t.Where)
	if t.datagram {
		return agent.DatagramALPN(machine), agent.DatagramALPN(group)
	}
	return machine, group
}

// negotiated is cs's protocol without the head exchange's suffix.
func negotiated(cs tls.ConnectionState) string {
	return strings.TrimSuffix(cs.NegotiatedProtocol, orggossip.GossipALPNSuffix)
}

// directName is the name a direct path's pair dials for t's session cs:
// t's own, or for an open by name the form the server negotiated, the
// group dial <service>@<where> or the name <where>/<service>.
func directName(t Target, cs tls.ConnectionState) string {
	if t.Kind != NameTarget {
		return agentID(t)
	}
	if _, groupP := nameProtos(t); negotiated(cs) == groupP {
		return t.Service + "@" + t.Where
	}
	return t.String()
}

// orgServerName is the organisation machine a machine dial checks: the
// machine of <machine>.<agent> (another relay machine's agent), else the
// agent itself.
func orgServerName(t Target) string {
	if t.Kind == MachineTarget {
		return t.Machine
	}
	return t.Agent
}

// cutRaw ends raw as a reset: a direct-path session's (its Reset: the
// ABORT on its current path, direct or relayed) or a link session's, else
// its Close. A direct-path session's Close is its clean end, which waits
// for the peer's: a revoked agent's bytes would flow meanwhile
// (TestCutRawResetsADirectSession).
func cutRaw(raw net.Conn) {
	if r, ok := raw.(interface{ Reset() error }); ok {
		_ = r.Reset()
		return
	}
	_ = raw.Close()
}

// orgDirect is the organisation sessions' direct paths, made at the first
// session that asks, with this machine's identity org.
func (d *Dialer) orgDirect(org *orgid.Identity) (*agent.DirectClient, error) {
	return d.directClient("", func() (*agent.DirectClient, error) {
		return agent.NewDirectClient(agent.DirectClientConfig{
			Machine: org,
			Relayed: func(ctx context.Context, agentID string) (net.Conn, error) {
				return d.openAnswered(ctx, &pb.TCPData{AgentId: agentID, TargetAddr: agent.DirectServiceName, E2Ee: true})
			},
			RelayedGroup: func(ctx context.Context, name string, exclude []string) (net.Conn, error) {
				if _, svc, ok := strings.Cut(name, "/"); ok { // an open by name's (directName)
					return d.openAnswered(ctx, &pb.TCPData{Name: name, TargetAddr: svc, E2Ee: true, Exclude: exclude})
				}
				svc, _, _ := strings.Cut(name, "@") // a group dial's, <service>@<group>
				return d.openAnswered(ctx, &pb.TCPData{AgentId: name, TargetAddr: svc, E2Ee: true, Exclude: exclude})
			},
			QADTLS:     func(string) *tls.Config { return d.relayTLS(d.cfg.Relay) },
			OwnQAD:     d.ownQAD(),
			NetMonitor: netMonitor(),
			NetChange:  d.relayChanged,
		})
	})
}

// ownQAD is this machine's own relay's QAD address, taken when the
// agent's relay (the offer's) does not answer: its agent-link address,
// whose port number its QUIC agent link shares.
func (d *Dialer) ownQAD() string {
	if d.cfg.AgentRelay != "" {
		return d.cfg.AgentRelay
	}
	return d.cfg.Relay
}

// directClient is the Dialer's direct paths for key, made by mk at the
// first session that asks; refused once the Dialer is closed.
func (d *Dialer) directClient(key string, mk func() (*agent.DirectClient, error)) (*agent.DirectClient, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errClosed
	}
	if dc := d.direct[key]; dc != nil {
		return dc, nil
	}
	dc, err := mk()
	if err == nil {
		d.direct[key] = dc
	}
	return dc, err
}

// openAnswered opens a session through the relay, answered: to an agent's
// reserved direct service (a control exchange, a re-attach), or to a group
// dial's service, the machines it excludes left out.
func (d *Dialer) openAnswered(ctx context.Context, open *pb.TCPData) (net.Conn, error) {
	ls, err := d.openData(ctx, open)
	if err != nil {
		return nil, err
	}
	if err := ls.Answered(ctx); err != nil {
		_ = ls.Close()
		return nil, err
	}
	return ls, nil
}

// gossip runs the session's head exchange when the server negotiated it
// (orggossip.ExchangeHeads, root-held membership section 2): org takes the
// server's entries and CRL of issuers, the server the client's. Its
// refusal after the exchange, or its check's alert read here, is the
// server's refusal of this machine (CodeE2EEClientRefused).
func (c *Conn) gossip(ctx context.Context, org *orgid.Identity) error {
	if !strings.HasSuffix(c.tc.ConnectionState().NegotiatedProtocol, orggossip.GossipALPNSuffix) {
		return nil
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.tc.SetDeadline(dl)
		defer func() { _ = c.tc.SetDeadline(time.Time{}) }()
	}
	_, err := orggossip.ExchangeHeads(c.tc, org, false, nil)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, orggossip.ErrGossipRefused):
		return &Error{Code: CodeE2EEClientRefused, Message: "the service refused this machine after the session's head exchange (the organisation's member log, or its CRL of issuers, no longer admits it): " + err.Error(), Err: err}
	case ctx.Err() != nil:
		return &Error{Code: CodeUnreachable, Message: "no head exchange within the open timeout (trace " + c.trace + ")", Err: ctx.Err()}
	}
	if e := clientRefused(err); e != err {
		return e
	}
	return &Error{Code: CodeReset, Message: "the session's head exchange: " + err.Error(), Err: err}
}
