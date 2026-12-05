// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/nfltr/relay/client/orggossip"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/relay/client/orgaudit"
	"github.com/nfltr/relay/client/tlsend"
	"github.com/nfltr/relay/proto/wire/agentservices"
)

// Org is an organisation's identity for a tcp service in organisation mode
// (Service.Org), the
// only end-to-end encrypted tcp mode: the agent ends its sessions' TLS
// with this machine's certificate and admits a client only by its
// certificate, checked by CheckClient. The SDK holds no policy of its
// own; client/orgid's Identity is one (spec/proverif/e2ee_tcp.pv, the
// service's half).
type Org interface {
	// Certificate is this machine's certificate chain (its leaf, then its
	// issuer's certificate) and key, read at every handshake: a renewed
	// certificate serves the next session.
	Certificate() (*tls.Certificate, error)
	// CheckClient checks a client's certificates (its leaf, then its
	// issuer's) at now: the chain to the organisation's root, NotAfter,
	// the issuer's current CRL, and an organisation access rule that lets
	// it use one of services on this machine (the root's signed policy,
	// client/orgid TakeStatus). until is when the admission lapses: the
	// session ends then.
	CheckClient(certs []*x509.Certificate, services []string, now time.Time) (until time.Time, err error)
	// Changed is closed at the next change of what CheckClient checks
	// against (a CRL, a root, a certificate); open sessions are checked
	// again then, and a refused one ends.
	Changed() <-chan struct{}
}

// OrgAuditor is an Org that keeps an audit record of each session it
// admits (relay org orgmachine.Machine: a signed, numbered line of the
// machine's log at the session's open and at its end), and of each client
// it refuses. Audit is called in the handshake once CheckClient admitted
// certs to service (one of services), and the end it returns once the
// session ended; its error (the open record not written) refuses the
// session before any byte (spec/AuditLog.tla ServedIsDurable).
// AuditRefused once CheckClient refused certs service, why.
type OrgAuditor interface {
	Audit(certs []*x509.Certificate, service string, services []string, opened time.Time) (end func(orgaudit.End), err error)
	AuditRefused(certs []*x509.Certificate, service string, why error, at time.Time)
}

// AuditReserver is an OrgAuditor that lists a session id in its owner
// file ahead of any session (orgaudit.Log.Reserve): a serving table calls
// it once at its start, so its first session's open waits for its open
// line only (spec/AuditLog.tla Intent).
type AuditReserver interface {
	ReserveAudit()
}

// ErrOrgSessionUnrecorded: the serving machine could not write the
// session's open record, so it refused the session. The client sees a TLS
// alert.
var ErrOrgSessionUnrecorded = errors.New("e2ee: the session's access record was not written: the machine refuses an unrecorded session")

// ErrOrgClientRefused: a session's client presented no certificate the
// organisation admits to the service. It sees a TLS alert.
var ErrOrgClientRefused = errors.New("e2ee: the organisation does not admit this client to the service")

// orgAdmission is what a session's handshake admitted: the client's
// certificates and when the admission lapses; with audit, end is its
// open record's close (OrgAuditor), written once the handshake admitted it.
type orgAdmission struct {
	certs  []*x509.Certificate
	until  time.Time
	audit  bool
	end    func(orgaudit.End)
	vendor bool // admitted, or not, once the head exchange brought the client's organisation (orggossip.ServeVendor)
}

// open writes the session's open record (OrgAuditor) for certs to
// service, now: an error refuses the session before any byte
// (spec/AuditLog.tla ServedIsDurable).
func (a *orgAdmission) open(o Org, certs []*x509.Certificate, service string, services []string, now time.Time, logger *slog.Logger) error {
	au, ok := o.(OrgAuditor)
	if !ok || !a.audit {
		return nil
	}
	end, err := au.Audit(certs, service, services, now)
	if err != nil {
		logger.Warn("e2ee tcp: session refused: its access record was not written", "service", service, "error", err)
		return fmt.Errorf("%w: %v", ErrOrgSessionUnrecorded, err)
	}
	a.end = end
	return nil
}

// vendorTaker is o when it takes a client's organisation from the head
// exchange (orggossip.ServeVendor).
func vendorTaker(o Org) (orggossip.Gossiper, orggossip.VendorTaker, bool) {
	g, ok := o.(orggossip.Gossiper)
	t, tok := o.(orggossip.VendorTaker)
	return g, t, ok && tok
}

// close writes the session's close record, when it has an open one.
func (a *orgAdmission) close(e orgaudit.End) {
	if a.end != nil {
		a.end(e)
		a.end = nil
	}
}

// errNoServiceProtocol: the client offered no service protocol (an old
// client): a hard cut, no session without the binding.
var errNoServiceProtocol = errors.New("e2ee: the client named no service (ALPN): a client of this release dials by service")

// orgServerConfig is TLS 1.3 with o's machine certificate (read once per
// session) and a client certificate required (crypto/tls checks its
// CertificateVerify against the certificate's key) and checked by o for
// groups, into adm; the session's service protocols only (bind.protos: an
// offer of another ends the handshake with no_application_protocol, and
// one without a protocol is refused). No other mode: a client without an
// organisation certificate is refused (e2ee_tcp.pv mutant
// downgrade-any-client). VerifyConnection, not VerifyPeerCertificate,
// runs on a resumed session too; tickets are off.
func orgServerConfig(o Org, services []string, bind serviceBind, adm *orgAdmission, logger *slog.Logger) (*tls.Config, error) {
	cert, err := o.Certificate()
	if err != nil {
		return nil, err
	}
	protos := bind.protos(cert)
	if _, ok := o.(orggossip.Gossiper); ok {
		protos = gossipProtos(protos)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{*cert},
		NextProtos:             protos,
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol == "" {
				logger.Warn("e2ee tcp: client refused", "error", errNoServiceProtocol)
				return errNoServiceProtocol
			}
			now := time.Now()
			until, err := o.CheckClient(cs.PeerCertificates, services, now)
			if _, _, ok := vendorTaker(o); ok && adm.audit && errors.Is(err, orggossip.ErrVendorUnheld) && strings.HasSuffix(cs.NegotiatedProtocol, orggossip.GossipALPNSuffix) {
				adm.certs, adm.vendor = cs.PeerCertificates, true // a vendor's engineer: decided after the head exchange (serveE2EETCP)
				return nil
			}
			if err != nil {
				logger.Warn("e2ee tcp: organisation client refused", "error", err)
				if a, ok := o.(OrgAuditor); ok {
					a.AuditRefused(cs.PeerCertificates, bind.service, err, now)
				}
				return fmt.Errorf("%w: %v", ErrOrgClientRefused, err)
			}
			if err := adm.open(o, cs.PeerCertificates, bind.service, services, now, logger); err != nil {
				return err
			}
			adm.certs, adm.until = cs.PeerCertificates, until
			return nil
		},
	}, nil
}

// gossipProtos are protos, each a stream service's offered first with
// orggossip.GossipALPNSuffix: a client that offers it runs the session's head
// exchange (serverGossip), an older one meets the plain protocol.
func gossipProtos(protos []string) []string {
	var out []string
	for _, p := range protos {
		if !strings.HasPrefix(p, DatagramALPNPrefix) {
			out = append(out, p+orggossip.GossipALPNSuffix)
		}
		out = append(out, p)
	}
	return out
}

// serverGossip runs the head exchange on an admitted session whose
// protocol asked for it (nfltr root-held-membership section 2): o takes the
// client's entries and CRL of issuers, then admit checks the client again
// before the session's first byte; its refusal is the session's.
func serverGossip(tc *tlsend.Conn, o Org, admit func() error) error {
	g, ok := o.(orggossip.Gossiper)
	if !ok || !strings.HasSuffix(tc.ConnectionState().NegotiatedProtocol, orggossip.GossipALPNSuffix) {
		return nil
	}
	_, err := orggossip.ExchangeHeads(tc, g, true, admit)
	return err
}

// holdAdmission ends a session at its admission's end: cut is called at
// until, or at a change (changed closed) after which check refuses it; a
// change check still passes moves until (Enrol.tla NoExpiredSession and
// RevocationBound: mutants no-expiry-timer, no-cut-on-update). next
// returns the channel of the change after the one just taken; take
// changed before the check that admitted the session, so a change between
// the two is not missed. It returns when done is closed or after cut.
//
// cut is told why: orgaudit.ReasonExpiry at until, ReasonRevoked at a
// change the check refuses.
func holdAdmission(until time.Time, changed <-chan struct{}, next func() <-chan struct{}, check func(now time.Time) (time.Time, error), cut func(reason string), done <-chan struct{}) {
	t := time.NewTimer(time.Until(until))
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			cut(orgaudit.ReasonExpiry)
			return
		case <-changed:
			changed = next()
			u, cerr := check(time.Now())
			if cerr != nil {
				cut(orgaudit.ReasonRevoked)
				return
			}
			t.Reset(time.Until(u))
		}
	}
}

// checkOrgTunnel is checkOrgService of Config's tunnel (TCPE2EEOrg needs
// TCPE2EEOnly, which needs TCPForwardAddr).
func checkOrgTunnel(cfg Config) error {
	e2ee := agentservices.E2EEDefault
	if cfg.TCPE2EEOnly {
		e2ee = agentservices.E2EEOn
	}
	return checkOrgService(Service{Name: "tcp tunnel", Kind: agentservices.TCP, E2EE: e2ee, Org: cfg.TCPE2EEOrg})
}

// checkOrgService: a tcp service with E2EE On is in organisation mode
// (Org), the only end-to-end encrypted tcp mode; Org is only that. Who may
// open it is the organisation's signed access rules (Org.CheckClient),
// never the service's own list.
func checkOrgService(s Service) error {
	switch {
	case s.Org == nil && s.NF1 == nil && s.Kind.Sessions() && s.E2EE == agentservices.E2EEOn:
		return fmt.Errorf("service %q: e2ee %q needs organisation mode (Org) or a capability address (NF1)", s.Name, agentservices.E2EEOn)
	case s.Org == nil:
		return nil
	case !s.Kind.Sessions() || s.E2EE != agentservices.E2EEOn:
		return fmt.Errorf("service %q: organisation mode needs a tcp or udp service with e2ee %q", s.Name, agentservices.E2EEOn)
	}
	return nil
}

// checkIdentity: Identity is an organisation-mode tcp service's.
func checkIdentity(s Service) error {
	switch {
	case s.Identity != IdentityOff && s.Identity != IdentityHTTP && s.Identity != IdentityProxyV2:
		return fmt.Errorf("service %q: identity %q (want %q or %q)", s.Name, s.Identity, IdentityHTTP, IdentityProxyV2)
	case s.Identity != IdentityOff && (s.Org == nil || s.Kind != agentservices.TCP):
		return fmt.Errorf("service %q: identity %q tells who called from the client's organisation certificate: it needs a tcp service in organisation mode", s.Name, s.Identity)
	}
	return nil
}

// serveE2EETCP serves an end-to-end encrypted session of a tcp service in
// organisation mode: TLS (orgServerConfig) on s, the plaintext bridged to
// target, each side's end passed on as a half close (TLS close_notify on
// s), and the session ended at its admission's end (holdAdmission): a cut
// is a reset to both ends. A session that ends without the client's
// close_notify (the relay cut it) is a reset to the target, never its half
// close (tlsend; CLAIMS-A Q5, TestOrgSessionCutIsResetAtTarget); a
// target's reset is one to the client, no close_notify (Join calls
// tlsend's Reset, TestOrgSessionTargetResetIsResetAtClient).
// A refused client gets a TLS alert and the target is never dialled
// (dial runs once the handshake admitted the client: TestOrgRefusedSessionNeverDialsTarget).
//
// A session whose first byte is no TLS record asked for direct paths: its
// stream is framed (pathswitch) under the TLS, and with Service.Direct on
// it may move (direct_server.go); without it the framed session stays on
// the relay.
//
// On a service with direct paths, a stream whose first byte is
// directControlMark is a control exchange (a group dial's first toward
// this agent), never a session: the target is not dialled.
func serveE2EETCP(s net.Conn, dial targetDial, p sessionPlan, logger *slog.Logger) {
	if p.direct != nil {
		first, peeked, err := peekFirst(s, e2eeHeaderTimeout)
		if err != nil {
			_ = s.Close()
			return
		}
		if first == directControlMark {
			p.direct.controlSession(s, p.org, p.services, p.bind, p.relay, logger) // s: the mark read
			return
		}
		s = peeked
	}
	ps, s, err := startDirect(s, p.direct)
	if err != nil {
		return
	}
	handshook := func() {}
	if ps != nil && p.direct != nil {
		handshook = p.direct.handshaking()
		defer handshook()
	}
	adm := orgAdmission{audit: true}
	unserved := func(reason string) { // an open record's session that carried no byte
		adm.close(orgaudit.End{Closed: time.Now(), Reason: reason, Path: PathRelayed})
	}
	changed := p.org.Changed() // before the check: a change after it is seen
	cfg, err := orgServerConfig(p.org, p.services, p.bind, &adm, logger)
	if err != nil {
		logger.Warn("e2ee tcp: this machine's certificate", "error", err)
		_ = s.Close()
		return
	}
	tc := tlsend.Server(s, cfg)
	_ = tc.SetDeadline(time.Now().Add(e2eeHeaderTimeout))
	if err := tc.Handshake(); err != nil {
		logger.Debug("e2ee tcp: handshake failed", "error", err)
		unserved(orgaudit.ReasonError)
		_ = s.Close()
		return
	}
	admit := func() error {
		u, err := p.org.CheckClient(adm.certs, p.services, time.Now())
		if err == nil {
			adm.until = u
		}
		return err
	}
	gerr := error(nil)
	if g, _, _ := vendorTaker(p.org); adm.vendor { // the client's organisation first, then its check and record
		gerr = orggossip.ServeVendor(tc, g, func() error {
			if err := admit(); err != nil {
				return err
			}
			return adm.open(p.org, adm.certs, p.bind.service, p.services, time.Now(), logger)
		})
	} else {
		gerr = serverGossip(tc, p.org, admit)
	}
	if err := gerr; err != nil {
		logger.Warn("e2ee tcp: organisation client refused after the head exchange", "error", err)
		if a, ok := p.org.(OrgAuditor); ok {
			a.AuditRefused(adm.certs, p.bind.service, err, time.Now())
		}
		unserved(orgaudit.ReasonRevoked)
		_ = tc.Close()
		return
	}
	gin, gout := tc.Bytes() // the head exchange's frames: not the session's bytes (its audit)
	_ = tc.SetDeadline(time.Time{})
	target := dial() // admitted and recorded: only now is the service reached
	if target == nil {
		unserved(orgaudit.ReasonError)
		return
	}
	if ps != nil && p.direct != nil {
		if key, err := sessionKey(tc.ConnectionState()); err == nil {
			setDirect(target, p.direct.register(ps, key))
		}
	}
	handshook()
	var reason atomic.Pointer[string] // why it ended, when not by either side
	var endAt time.Time               // when it ended, and its bytes then (stopped)
	var endIn, endOut int64
	stopped := func() { endAt = time.Now(); endIn, endOut = tc.Bytes() }
	defer func() {
		if endAt.IsZero() {
			stopped()
		}
		e := orgaudit.End{Closed: endAt, Reason: orgaudit.ReasonClosed, Path: PathRelayed}
		e.In, e.Out = endIn-gin, endOut-gout
		if r := reason.Load(); r != nil {
			e.Reason = *r
		}
		if ps != nil {
			e.Path = ps.Path()
		}
		adm.close(e)
	}()
	done, held := make(chan struct{}), make(chan struct{})
	defer close(done) // before the audit's end: the hold returns, and its reason is set
	go func() {
		defer close(held)
		holdAdmission(adm.until, changed, p.org.Changed,
			func(now time.Time) (time.Time, error) { return p.org.CheckClient(adm.certs, p.services, now) },
			func(why string) {
				reason.Store(&why)
				logger.Info("e2ee tcp: organisation admission ended, session cut")
				if revokeDatagrams(target) {
					// its flows told why on the session, which then ends
					// cleanly; reset if the client holds it on.
					time.AfterFunc(directCutGrace, func() { _ = tc.Reset(); dropTarget(target) })
					return
				}
				_ = tc.Reset()
				dropTarget(target)
			}, done)
	}()
	sess, err := peerlink.Session(tc), error(nil)
	if p.ident != IdentityOff { // IdentityOff reads nothing of the caller
		sess, err = withIdentity(p.ident, tc, target, p.org, callerOf(adm.certs[0], p.bind.service))
	}
	if err != nil {
		logger.Warn("e2ee tcp: the caller's identity to the target", "error", err)
		why := orgaudit.ReasonError
		reason.Store(&why)
		_ = tc.Reset()
		dropTarget(target)
		return
	}
	_ = joinTarget(sess, ackerOf(s), target)
	stopped()
	if reason.Load() == nil && !tc.Notified() {
		// Cut in transit, not ended by the client: the relay may have cut
		// it on a revoke this machine has not taken yet (a session from
		// another relay account: the relay ends it on the organisation's
		// new status). The hold takes that change within cutSettle and
		// records why; else the end is "closed".
		select {
		case <-held:
		case <-time.After(cutSettle):
		}
	}
}

// serveNF1 serves a session of a service under a capability address: the
// listener's rendezvous answer, pinned TLS and proof on s (nf1.Listener),
// then the plaintext bridged to the target dial reaches. A refused
// client's target is never dialled.
func serveNF1(ctx context.Context, s net.Conn, dial targetDial, p sessionPlan, logger *slog.Logger) {
	hctx, cancel := context.WithTimeout(ctx, e2eeHeaderTimeout)
	w, bind := tlsend.Wrap(s) // a target's reset reaches the client as one (TestNF1TargetResetIsResetAtClient)
	tc, err := p.nf1.Accept(hctx, w)
	cancel()
	if err != nil {
		logger.Debug("nf1: session refused", "error", err)
		return
	}
	target := dial()
	if target == nil {
		return
	}
	_ = joinTarget(bind(tc.(*tls.Conn)), ackerOf(s), target) // Admit's
}

// cutSettle bounds how long the end of a session cut in transit waits for
// the change that may have caused the cut (serveE2EETCP): the relay pushes
// an organisation's new status to its machines as it takes it, and they
// learn it within 30 s (nfltr access approvers prints that bound).
var cutSettle = 30 * time.Second
