// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/relay/client/agent"
	"github.com/nfltr/relay/client/capaddr"
	"github.com/nfltr/relay/client/nf1"
	"github.com/nfltr/relay/client/tlsend"
	relayv1 "github.com/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/relay/proto/pb"
	"github.com/nfltr/relay/proto/wire/dataplane"
)

// Sessions to a capability address (nf1...): at the address's relay only, over a
// data connection of their own with no credential, through the agent's
// rendezvous answer, TLS pinned to the address and the secret's proof
// (nf1.ClientTLS). With DialOptions.Direct the session is framed for direct
// paths when the listener's signed answer says it takes them (nf1-direct):
// pathswitch inside the session's TLS, each later epoch a channel of its own.
// Its errors are the rendezvous decision's section 6. An nf1 dial waits for its
// answer (Early does not apply: the handshake needs it) and is always end-to-end
// encrypted. Without direct paths its ClientHello goes with the open, the
// answers taken before TLS reads (nf1.AnswerConn: one round trip through the
// relay and the agent less).

// dialNF1 opens one session to t's address.
func (d *Dialer) dialNF1(ctx context.Context, t Target, o DialOptions) (*Conn, error) {
	if o.Plain {
		return nil, usage("an nf1 address is always end-to-end encrypted: Plain does not apply")
	}
	addr := t.Address
	early := o.Direct == DirectOff // direct paths frame the session by the answer's hints
	ls, mux, err := d.nf1Open(ctx, addr, !early)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = mux.Close() })
	// Every refusal after the open (the answer, the kind, the handshake)
	// closes the session itself, not only its data connection: a session
	// left to the GC is a leak (link debug mode, TestNF1RefusalClosesSession).
	fail := func(err error) (*Conn, error) {
		stop()
		if errors.Is(err, nf1.ErrDirectRequired) {
			_ = nf1.AbortDirectRequired(ls) // the agent reads the same reason
		}
		_ = ls.Close()
		d.dropMux(mux, false)
		return nil, err
	}
	raw, done := net.Conn(ls), ls.Done()
	var ac *nf1.AnswerConn
	var hints []byte
	if early {
		ac = nf1.EarlyAnswer(ls, addr, t.datagram, func() error { return answered(ctx, ls) }) // its kind check is BIND:cap.kind
		raw = ac
	} else {
		hints, err = nf1.ReadAnswer(ls, addr)
		if err == nil {
			err = nf1.CheckKind(hints, t.datagram) // the dial's kind (BIND:cap.kind)
		}
		if err != nil {
			return fail(handshakeError(ctx, err))
		}
	}
	anon := nf1.Anonymous(hints)   // served with no account: direct only
	var framed *agent.DirectClient // the session's direct paths: framed inside its TLS
	c := d.newConn(t, traceOf(ls))
	c.closers = append(c.closers, func(clean bool) { d.dropMux(mux, clean) })
	if !early {
		if anon && o.Direct == DirectOff { // not reached: an early dial's answer refuses a1 (nf1.AnswerConn)
			return fail(directRequired(nf1.ErrDirectRequired))
		}
		if anon && !nf1.TakesDirect(hints) { // an older agent's (hint d1): its direct paths are not this layering's
			return fail(directRequired(fmt.Errorf("the address's agent takes no direct path this nfltr speaks (it is older: update it): %w", nf1.ErrDirectRequired)))
		}
		if !nf1.TakesDirect(hints) {
			c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: agent.ReasonOff})
		} else if dc, err := d.nf1Direct(addr); err != nil {
			if anon {
				return fail(directRequired(fmt.Errorf("no direct-path socket: %w", err)))
			}
			c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_socket"})
		} else {
			framed = dc
		}
	}
	w, bind := tlsend.Wrap(raw)
	clientTLS := nf1.ClientTLS
	if framed != nil {
		clientTLS = nf1.ClientTLSFramed // pathswitch inside this TLS (relay spec/proverif/direct_once.pv epoch 0)
	}
	tc, err := clientTLS(ctx, w, addr)
	if err != nil && ac != nil && ac.Err() != nil {
		err = ac.Err() // the answers' refusal, not the handshake it ended
	}
	if err != nil {
		return fail(handshakeError(ctx, err))
	}
	if !stop() { // ctx ended as the session opened
		return fail(handshakeError(ctx, ctx.Err()))
	}
	c.tc = bind(tc)
	c.s, c.done = c.tc, done
	if framed != nil {
		c.ds = framed.StartNF1(ls, c.tc)
		c.s, c.done = c.ds.Conn().(session), c.ds.Done()
	}
	if c.ds != nil {
		route := agent.NF1Route{Addr: addr, Open: d.nf1Relayed(addr), Anonymous: anon}
		err := c.ds.RunNF1(tc.ConnectionState(), route, o.Direct, c.onPath)
		if err == nil && anon {
			// no byte of the service before the direct path: Dial returns
			// on it, or fails CodeDirectRequired at the direct-path bound
			err = c.ds.WaitDirect(ctx)
		} else if err != nil {
			c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_exporter"})
		}
		if err != nil && anon {
			_ = nf1.AbortDirectRequired(ls)
			_ = c.Reset()
			if errors.Is(err, nf1.ErrDirectRequired) || ctx.Err() == nil {
				return nil, directRequired(err)
			}
			return nil, handshakeError(ctx, err)
		}
	}
	return c, nil
}

// nf1Open opens a session to the address on a data connection of its own,
// answered by the relay; the Dialer owns the connection until dropMux.
// With wait false the relay's answer is not awaited (the caller's
// nf1.AnswerConn takes it).
func (d *Dialer) nf1Open(ctx context.Context, addr capaddr.Address, wait bool) (*dataplane.Session, *dataplane.Mux, error) {
	ls, mux, err := d.nf1OpenOn(ctx, addr)
	if errors.Is(err, link.ErrGoAway) {
		// The relay drains for a restart: open once more on a new data
		// connection to the same address, which the new process takes.
		ls, mux, err = d.nf1OpenOn(ctx, addr)
	}
	if err != nil {
		return nil, nil, err
	}
	if wait {
		err = answered(ctx, ls)
		if e, ok := errors.AsType[*Error](err); ok && e.Reason == relayv1.ErrorReason_ERROR_REASON_E2EE_UNAVAILABLE.String() {
			e.Code, e.Message = CodeRefused, "the relay does not allow end-to-end encrypted sessions: "+e.Message
		}
	}
	if err != nil {
		d.dropMux(mux, false)
		return nil, nil, err
	}
	return ls, mux, nil
}

// nf1OpenOn opens a session to the address on a new data connection.
func (d *Dialer) nf1OpenOn(ctx context.Context, addr capaddr.Address) (*dataplane.Session, *dataplane.Mux, error) {
	mux, err := d.nf1Upgrade(ctx, addr)
	if err != nil {
		return nil, nil, err
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = mux.Close()
		return nil, nil, errClosed
	}
	d.nf1Muxs[mux] = struct{}{}
	d.mu.Unlock()
	go func() { _ = mux.Serve(nil) }()
	if d.nf1Serving != nil {
		d.nf1Serving(mux)
	}
	ls, err := mux.Open(&pb.TCPData{Nf1Rid: addr.RID[:], E2Ee: true, Answer: true})
	if err != nil {
		d.dropMux(mux, false)
		return nil, nil, err
	}
	return ls, mux, nil
}

// dropMux ends an nf1 session's data connection: after the session's
// clean end once every frame buffered on it is written (Drain, at most
// muxDrain), so the peer reads the session's end, never a cut
// (TestNF1CloseKeepsWhatWasWritten); else at once.
func (d *Dialer) dropMux(m *dataplane.Mux, clean bool) {
	if clean {
		ctx, cancel := context.WithTimeout(context.Background(), muxDrain)
		_ = m.Drain(ctx)
		cancel()
	}
	_ = m.Close()
	d.mu.Lock()
	delete(d.nf1Muxs, m)
	d.mu.Unlock()
}

// nf1Relayed is the direct paths' way to the address (agent.NF1Route): a
// session whose Close ends its data connection.
func (d *Dialer) nf1Relayed(addr capaddr.Address) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		ls, mux, err := d.nf1Open(ctx, addr, true)
		if err != nil {
			return nil, err
		}
		return muxConn{Session: ls, end: func() { d.dropMux(mux, true) }}, nil
	}
}

// muxDrain bounds a clean end's drain of its data connection: one round
// trip to the relay (the GOAWAY's pong) on a live connection; the bound
// is only against a relay that stopped answering.
const muxDrain = 5 * time.Second

// muxConn is a session whose Close ends its own data connection.
type muxConn struct {
	*dataplane.Session
	end func()
}

func (c muxConn) Close() error {
	err := c.Session.Close()
	c.end()
	return err
}

// nf1Direct is the direct paths to addresses at addr's relay, made at the
// first session that asks: no identity of this machine's (the address's
// secret admits it), QAD at the address's relay.
func (d *Dialer) nf1Direct(addr capaddr.Address) (*agent.DirectClient, error) {
	hostport := d.nf1HostPort(addr)
	return d.directClient(hostport, func() (*agent.DirectClient, error) {
		return agent.NewDirectClient(agent.DirectClientConfig{
			QADTLS:     func(string) *tls.Config { return d.nf1TLS(hostport) },
			OwnQAD:     hostport,
			NetMonitor: netMonitor(),
			NetChange:  d.relayChanged,
		})
	})
}

// nf1HostPort is the address's relay with its port (443, or 80 for a
// plaintext relay, when it names none).
func (d *Dialer) nf1HostPort(addr capaddr.Address) string {
	if _, _, err := net.SplitHostPort(addr.Relay); err == nil {
		return addr.Relay
	}
	port := "443"
	if d.cfg.Plaintext {
		port = "80"
	}
	return net.JoinHostPort(addr.Relay, port)
}

// nf1TLS verifies the address's relay: Config.RelayTLS when it is
// Config.Relay (or no Relay is set), else the system roots. The session's
// security rests on the pin and the proof, not on it.
func (d *Dialer) nf1TLS(hostport string) *tls.Config {
	if d.cfg.Relay == "" || sameRelay(hostport, d.cfg.Relay) {
		return d.relayTLS(hostport)
	}
	host, _, _ := net.SplitHostPort(hostport)
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}

// sameRelay: a and b name one relay; the HTTPS port 443 is the same as
// none.
func sameRelay(a, b string) bool {
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ":443")) }
	return norm(a) == norm(b)
}

// nf1Upgrade makes a data connection to the address's relay with no
// credential.
func (d *Dialer) nf1Upgrade(ctx context.Context, addr capaddr.Address) (*dataplane.Mux, error) {
	hostport := d.nf1HostPort(addr)
	unreachable := func(err error) error {
		return &Error{Code: CodeUnreachable, Message: fmt.Sprintf("relay %s: %v", addr.Relay, err), Err: errors.Join(nf1.ErrUnreachable, err),
			Unopened: relayDialFailed(err)}
	}
	nc, err := d.dialRelay(ctx, hostport)
	if err != nil {
		return nil, unreachable(err)
	}
	if !d.cfg.Plaintext {
		tc := tls.Client(nc, d.nf1TLS(hostport))
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = nc.Close()
			return nil, unreachable(err)
		}
		nc = tc
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	mux, _, err := dataplane.Upgrade(ctx, nc, addr.Relay, "", dataWindow)
	_ = nc.SetDeadline(time.Time{})
	if err == nil {
		return mux, nil
	}
	_ = nc.Close()
	nu, ok := errors.AsType[*dataplane.NoUpgradeError](err)
	switch {
	case ok && nu.Status == http.StatusUnauthorized: // a relay that serves no nf1 addresses
		return nil, &Error{Code: CodeNotFound, Message: "no nf1 service at this address (the relay serves no capability addresses)", Err: nf1.ErrNotServed}
	case ok && nu.Status == http.StatusTooManyRequests:
		return nil, &Error{Code: CodeRefused, Message: "the relay refused: too many connections from this address", Err: nf1.ErrRefused}
	}
	return nil, unreachable(err)
}

// handshakeError is the *Error of the rendezvous answer's or nf1.ClientTLS's
// error.
func handshakeError(ctx context.Context, err error) error {
	if e, ok := errors.AsType[*Error](err); ok { // the relay's answer, already typed
		return e
	}
	switch {
	case errors.Is(err, capaddr.ErrPin), errors.Is(err, capaddr.ErrRendezvous), errors.Is(err, capaddr.ErrTLS), errors.Is(err, nf1.ErrAnswer):
		return &Error{Code: CodeE2EEPinMismatch, Message: "the server is not this address's: " + err.Error(), Err: err}
	case errors.Is(err, nf1.ErrDirectRequired):
		return directRequired(err)
	case errors.Is(err, nf1.ErrKind):
		return &Error{Code: CodeUsage, Message: "kind_mismatch: " + err.Error(), Err: err}
	case errors.Is(err, capaddr.ErrProof):
		return &Error{Code: CodeE2EEClientRefused, Message: "the server refused this address's secret (it serves another address now, or the address was replaced)", Err: err}
	case ctx.Err() != nil:
		return &Error{Code: CodeUnreachable, Message: "no nf1 handshake within the open timeout", Err: ctx.Err()}
	}
	return &Error{Code: CodeReset, Message: "the session ended during the nf1 handshake: " + err.Error(), Err: err}
}
