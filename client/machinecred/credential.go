// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package machinecred presents a machine's certificate to the relay
// (client/machinecert holds the key, the certificate and the files
// `nfltr config login` saves). Every program that talks to the relay as
// this machine (nfltr's CLI and agents, nfltr-send, your own) reads them
// through Credential: ForRelay loads the pair once per process and
// directory, Credential.Run renews it in place with machinecert.Loop (each
// new connection presents the newest; a renewal never writes over a pair
// `nfltr config login` put in the directory since), and the credential is
// presented on gRPC (RelayTLS, TLSConfig) and on HTTP (Transport,
// TransportFor, HTTPClient: each connection closes before the certificate
// it presented expires). The relay authenticates the machine from the certificate
// alone; a refused certificate ends the command with ErrRefused
// (Credential.Refusal). Machines resolves a machine name of the caller's
// account to its id (GET /api/v1/machines/resolve).
package machinecred

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/relay/client/machinecert"
	"github.com/nfltr/relay/client/relayoutage"
	"github.com/nfltr/relay/client/relaytrust"
	relayv1 "github.com/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	spb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

// Credential is the machine certificate a process presents to the relay
// as its TLS client certificate, instead of an API key: a machine that
// holds one for the relay presents only it (chosen once at start, never
// switched to the key at run time: a fallback would let a revoked machine
// keep working on its key). Run renews it in place (at half its lifetime,
// up to 10 % later: machinecert.Loop), so each new connection presents the
// newest. An expired one (the machine was off, or the relay's accounts
// service out of reach) is renewed before a handshake presents it, with
// the machine's key, while the relay's grace lasts; until it is, the
// handshake fails as a network error and the caller redials (relay-server
// spec/MachineAuth.tla Refused, BackAfterExpiry). A refused certificate
// (revoked, rotated away, past the grace) ends the command with
// ErrRefused.
type Credential struct {
	key       *ecdsa.PrivateKey
	dir       string
	host, id  string             // the relay's host and the machine: never change
	name      string             // the machine's name in its account, as loaded
	s         *machinecert.Saved // the certificate as last saved; under mu
	cur       atomic.Pointer[tls.Certificate]
	refused   atomic.Bool            // the renewal was refused for good
	reason    atomic.Int32           // ... and the Reason it named
	signIn    atomic.Pointer[string] // SetSignIn's command
	running   atomic.Bool            // Run started the renewal
	runMu     sync.Mutex             // holds holders, stopRenew, renewed
	holders   int                    // Run calls not stopped yet
	stopRenew context.CancelFunc     // ends the renewer
	renewed   chan struct{}          // closed when the renewer has finished
	mu        sync.Mutex             // one renewal at a time (Run's loop, a handshake's); holds s
}

// ErrRefused ends a command whose machine certificate the relay refused;
// the API key is never tried instead.
// Its words name no program's command and no certificate: the program
// names its sign-in command (SetSignIn), which Refusal's error ends with
// (lane CERTGAPS: past the grace nfltr up printed the command four times,
// with the relay's answer and its "certificate").
var ErrRefused = errors.New("the relay no longer accepts this machine (revoked, or offline for more than 90 days)")

// SetSignIn names the command that signs this machine in again (nfltr's
// depends on the relay in use): Refusal's error ends "sign in again: cmd".
func (c *Credential) SetSignIn(cmd string) { c.signIn.Store(&cmd) }

// Reason is why the relay refused this machine, as its refusal names it
// (a google.rpc.ErrorInfo reason; relay-server
// docs/decisions/machine-refusal-reason-2026-11-29.md). ReasonUnknown: the
// refusal names none (an older relay, or a path that does not type it).
type Reason int32

// Reasons.
const (
	ReasonUnknown     Reason = iota
	ReasonRevoked            // ERROR_REASON_MACHINE_REVOKED
	ReasonExpired            // ERROR_REASON_MACHINE_EXPIRED: past the renewal grace
	ReasonNotEnrolled        // ERROR_REASON_MACHINE_NOT_ENROLLED
)

// ReasonNamed is the Reason of an ERROR_REASON_* name (ReasonUnknown for
// another).
func ReasonNamed(name string) Reason {
	switch name {
	case relayv1.ErrorReason_ERROR_REASON_MACHINE_REVOKED.String():
		return ReasonRevoked
	case relayv1.ErrorReason_ERROR_REASON_MACHINE_EXPIRED.String():
		return ReasonExpired
	case relayv1.ErrorReason_ERROR_REASON_MACHINE_NOT_ENROLLED.String():
		return ReasonNotEnrolled
	}
	return ReasonUnknown
}

// ReasonOf is the Reason err's refusal names: a RefusedError's, a gRPC
// status's ErrorInfo, or the google.rpc.Status JSON of the relay's
// renewal answer (machinecert.RefusedError) or of its refused data
// connection (dataplane.NoUpgradeError).
func ReasonOf(err error) Reason {
	if r, ok := errors.AsType[*RefusedError](err); ok && r.Reason != ReasonUnknown {
		return r.Reason
	}
	if s, ok := status.FromError(err); ok && err != nil {
		if r := detailsReason(s.Details()); r != ReasonUnknown {
			return r
		}
	}
	if re, ok := errors.AsType[*machinecert.RefusedError](err); ok {
		return statusJSONReason([]byte(re.Message))
	}
	if nu, ok := errors.AsType[*dataplane.NoUpgradeError](err); ok {
		return statusJSONReason([]byte(nu.Body))
	}
	return ReasonUnknown
}

// statusJSONReason is the Reason of a google.rpc.Status as JSON (relay-core
// relaystatus.WriteHTTP).
func statusJSONReason(b []byte) Reason {
	var st spb.Status
	if protojson.Unmarshal(b, &st) != nil {
		return ReasonUnknown
	}
	return detailsReason(status.FromProto(&st).Details())
}

func detailsReason(details []any) Reason {
	for _, d := range details {
		if info, ok := d.(*errdetails.ErrorInfo); ok {
			if r := ReasonNamed(info.GetReason()); r != ReasonUnknown {
				return r
			}
		}
	}
	return ReasonUnknown
}

// Line is the one line a refusal for r says, ending with signIn (the
// program's sign-in command; "" none).
func (r Reason) Line(signIn string) string {
	msg, fix := ErrRefused.Error(), "sign in again"
	switch r {
	case ReasonRevoked:
		msg = "the relay no longer accepts this machine: it was revoked"
	case ReasonExpired:
		msg = "the relay no longer accepts this machine: its certificate expired more than 90 days ago (the machine was offline) and no longer renews"
	case ReasonNotEnrolled:
		msg, fix = "the relay knows no enrolled machine for this credential", "sign in to enrol it"
	}
	if signIn == "" {
		return msg
	}
	return msg + ": " + fix + ": " + signIn
}

// RefusedError is Refusal's error: ErrRefused, the relay's Reason and the
// sign-in command, one line (Reason.Line); the relay's answer is its cause
// (errors.As, a debug log), not its words.
type RefusedError struct {
	Reason Reason
	signIn string
	cause  error
}

func (r *RefusedError) Error() string { return r.Reason.Line(r.signIn) }

func (r *RefusedError) Is(target error) bool { return target == ErrRefused }
func (r *RefusedError) Unwrap() error        { return r.cause }

// ErrRenewing: the machine's certificate expired and its renewal has not
// gone through yet (the relay or its accounts service does not answer);
// a redial tries again, nothing to do.
var ErrRenewing = errors.New("this machine's sign-in expired and is renewing by itself (the relay does not answer yet); nothing to do")

// Refusal is err as the command's error: ErrRefused (err kept) when err is
// the relay's typed refusal of the credential (gRPC Unauthenticated, or
// PermissionDenied typed UNAUTHENTICATED; HTTP 401 or 403) or the renewal
// was refused for good;
// else err (a network error, retried with the same certificate).
func (c *Credential) Refusal(err error) error {
	if err == nil || errors.Is(err, ErrRefused) {
		return err
	}
	if c.refused.Load() || refusedByRelay(err) {
		r := &RefusedError{Reason: ReasonOf(err), cause: err}
		if r.Reason == ReasonUnknown { // the renewal's refusal named it
			r.Reason = Reason(c.reason.Load())
		}
		if p := c.signIn.Load(); p != nil {
			r.signIn = *p
		}
		return r
	}
	return err
}

func refusedByRelay(err error) bool {
	if nu, ok := errors.AsType[*dataplane.NoUpgradeError](err); ok {
		return nu.Status == http.StatusUnauthorized || nu.Status == http.StatusForbidden
	}
	// Unauthenticated, or PermissionDenied typed UNAUTHENTICATED (no
	// credential reached the relay): another PermissionDenied is the
	// relay's policy, such as an agent name this credential may not use
	// (relay-core grpcauth), never a refused certificate (pubcheck
	// 2026-11-18 showed one as "revoked").
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	switch s.Code() {
	case codes.Unauthenticated:
		return true
	case codes.PermissionDenied:
		for _, d := range s.Details() {
			if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetReason() == relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED.String() {
				return true
			}
		}
	}
	return false
}

// ponytail: one credential per process and directory (one renewal loop for
// the machine, whatever number of agents a process runs); Forget resets it.
var (
	credsMu sync.Mutex
	creds   = map[string]*Credential{}
)

// Forget drops the credentials loaded so far (the next ForRelay reads
// the files again).
func Forget() {
	credsMu.Lock()
	defer credsMu.Unlock()
	clear(creds)
}

// ForRelay is the credential dir holds for the relay at server (its gRPC
// address, HTTP address or URL); nil when dir holds no certificate or one
// for another relay. An expired one is still the credential: it is renewed
// before a handshake presents it (certificate).
func ForRelay(dir, server string) *Credential {
	credsMu.Lock()
	defer credsMu.Unlock()
	c, ok := creds[machinecert.CertPath(dir)]
	if !ok {
		c = load(dir)
		creds[machinecert.CertPath(dir)] = c
	}
	if c == nil || !sameRelay(c.host, server) {
		return nil
	}
	return c
}

// For is the credential an agent dialing server presents: nil when it
// gives its own certificate files (mTLS), dials in plaintext, or dir
// holds no certificate for server.
func For(dir, server string, useTLS, ownCert bool) *Credential {
	if ownCert || !useTLS {
		return nil
	}
	return ForRelay(dir, server)
}

// sameRelay: server (a gRPC address, an HTTP address or URL) is the relay
// whose host is host; a hosted relay's gRPC host is its HTTP host with
// "grpc." in front (proxyurl.RelayHTTPAddr). host may carry a port: the
// relay's `enrol-code --dir --relay` writes the gRPC host:port it names.
func sameRelay(host, server string) bool {
	return strings.TrimPrefix(machinecert.RelayHost(host), "grpc.") == strings.TrimPrefix(machinecert.RelayHost(server), "grpc.")
}

// load reads dir's certificate and the key it certifies as one pair: a
// login replaces them write-ahead (machinecert.SavePair), so a reader
// during a login, or after one stopped at any step, still finds a pair
// (lane CERTATOMIC, spec/pair/MachinePair.tla; guard
// TestLoadWaitsForTheWritersCertificate). With machinecert.KeyEnv the
// certificate must certify that key.
func load(dir string) *Credential {
	s, key, err := pair(dir)
	if err != nil {
		return nil
	}
	c := &Credential{key: key, dir: dir, host: s.RelayHost, id: s.MachineID, name: s.Name, s: s}
	t := s.TLS(key)
	c.cur.Store(&t)
	return c
}

func pair(dir string) (*machinecert.Saved, *ecdsa.PrivateKey, error) {
	if os.Getenv(machinecert.KeyEnv) == "" {
		return machinecert.LoadPair(dir)
	}
	s, err := machinecert.Load(dir)
	if err != nil {
		return nil, nil, err
	}
	key, err := loadKey(dir)
	if err != nil {
		return nil, nil, err
	}
	if pub, ok := s.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, errors.New(machinecert.CertPath(dir) + " certifies another key than " + machinecert.KeyEnv)
	}
	return s, key, nil
}

// loadKey is $NFLTR_MACHINE_KEY when set, else dir's machine.key.
func loadKey(dir string) (*ecdsa.PrivateKey, error) {
	v := os.Getenv(machinecert.KeyEnv)
	if v == "" {
		return machinecert.LoadKey(machinecert.KeyPath(dir))
	}
	blk, _ := pem.Decode([]byte(v))
	if blk == nil {
		return nil, errors.New(machinecert.KeyEnv + ": not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", machinecert.KeyEnv, err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New(machinecert.KeyEnv + ": not an ECDSA key")
	}
	return ek, nil
}

// KeyPEM is the machine key as machinecert.KeyEnv carries it: what a node hands the
// agent processes it launches.
func (c *Credential) KeyPEM() string {
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// MachineID is the machine the certificate names.
func (c *Credential) MachineID() string { return c.id }

// Name is the machine's name in its account as the certificate was saved
// ("" when it has none).
func (c *Credential) Name() string { return c.name }

// RelayTLS is the relay TLS configuration presenting the certificate (the
// relay's pin, as the SDK's own configuration has it).
func (c *Credential) RelayTLS(skipVerify bool) *tls.Config {
	base := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}, InsecureSkipVerify: skipVerify} // #nosec G402 -- --skip-verify is the operator's choice
	return c.TLSConfig(relaytrust.WithPin(base, os.Getenv(relaytrust.PinEnv)))
}

// TLSConfig is base (cloned) presenting the certificate: the newest at
// each handshake.
func (c *Credential) TLSConfig(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		ctx := context.Background() // a CertificateRequestInfo made outside a handshake has none
		if cri != nil && cri.Context() != nil {
			ctx = cri.Context()
		}
		return c.certificate(ctx)
	}
	return cfg
}

// certificate is the certificate a handshake presents: the newest; an
// expired one is renewed first (MachineAuth.tla Refused: never presented
// while the relay would renew it), ErrRenewing while that fails. After a
// final refusal the expired one is presented: the relay refuses it, and
// that refusal ends the command (ErrRefused).
func (c *Credential) certificate(ctx context.Context) (*tls.Certificate, error) {
	t := c.cur.Load()
	if c.refused.Load() || time.Now().Before(t.Leaf.NotAfter) {
		return t, nil
	}
	if _, err := c.renewOnce(ctx, nil, slog.Default()); err != nil && !c.refused.Load() {
		return nil, fmt.Errorf("%w: %w", ErrRenewing, err)
	}
	return c.cur.Load(), nil
}

// HTTP/2 health checks on the relay's HTTP calls, as mailboxclient's own
// default client has them (a long-poll's answer crosses a NAT that lost
// the connection's mapping; mailboxclient/health.go, guard
// TestLongPollAnswerCrossesALostNATMapping there).
const (
	pingAfter   = 5 * time.Second
	pingTimeout = 10 * time.Second
)

// closeEarly: a connection to the relay closes this long before the
// certificate it presented expires, so no call on it reaches a relay whose
// clock runs ahead (relay-server spec/README.md "Environment assumptions":
// skew below 5 min); one opened inside that window closes at the NotAfter.
const closeEarly = 5 * time.Minute

// Transport is TransportFor the relay's pinned certificate
// (relaytrust.PinEnv).
func (c *Credential) Transport() *http.Transport {
	return c.TransportFor(relaytrust.WithPin(nil, os.Getenv(relaytrust.PinEnv)))
}

// TransportFor is Go's default transport's settings verifying the relay
// with base (cloned; nil: the system roots), presenting the certificate on
// every connection to the relay's HTTP side (REST, mailboxes, presence,
// the Fleet API), with HTTP/2 health checks. The relay authenticates it as
// the machine at each request, as on gRPC. Each connection closes before
// the certificate its handshake presented expires (5 min before), so a
// long-lived process's next call opens one presenting the newest, an
// expired one renewed first (relay-server spec/MachineAuth.tla
// KeptConnValid, lane ISSUERKEEP; guard
// TestKeptConnectionPresentsTheRenewedCertificate). ponytail: through an
// HTTPS proxy net/http does its own TLS and no connection is closed; add a
// proxy-aware dialer when a relay client runs behind one.
func (c *Credential) TransportFor(base *tls.Config) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = c.TLSConfig(base)
	h2 := http.HTTP2Config{}
	if t.HTTP2 != nil {
		h2 = *t.HTTP2
	}
	h2.SendPingTimeout, h2.PingTimeout = pingAfter, pingTimeout
	t.HTTP2 = &h2
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second} // the default transport's
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialUntilExpiry(ctx, d, t.TLSClientConfig, network, addr) // read now: net/http adds "h2" to NextProtos first
	}
	return t
}

// dialUntilExpiry is a TLS connection to addr with cfg (TLSConfig's: it
// presents the newest certificate) that closes before the certificate it
// presented expires. net/http needs the *tls.Conn itself (HTTP/2's
// negotiation), so a timer closes it rather than a wrapper.
// ponytail: the timer holds a connection closed earlier until it fires (at
// most the certificate's lifetime); stop it from a wrapper if a process
// ever opens many.
func dialUntilExpiry(ctx context.Context, d *net.Dialer, base *tls.Config, network, addr string) (net.Conn, error) {
	raw, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := base.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName, _, _ = net.SplitHostPort(addr)
	}
	var presented *tls.Certificate
	if get := cfg.GetClientCertificate; get != nil {
		cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := get(cri)
			presented = cert
			return cert, err
		}
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// A certificate already past its end is presented only after a final
	// refusal (certificate): no timer, so the relay's refusal comes back
	// rather than a closed connection (guard
	// TestExpiredCertificateConnectionCarriesTheRelaysRefusal).
	if presented != nil && presented.Leaf != nil && time.Now().Before(presented.Leaf.NotAfter) {
		at := presented.Leaf.NotAfter.Add(-closeEarly)
		if !time.Now().Before(at) {
			at = presented.Leaf.NotAfter
		}
		time.AfterFunc(time.Until(at), func() { _ = tc.Close() })
	}
	return tc, nil
}

// HTTPClient is a client over Transport, bounded only by each call's
// context.
func (c *Credential) HTTPClient() *http.Client { return &http.Client{Transport: c.Transport()} }

// Run renews the certificate while a caller holds it: from Run until ctx
// ends or the returned stop is called. One renewer runs however many
// callers hold it (with the first one's logger). stop releases this
// caller's hold (a second call does nothing); the last holder's returns
// only once the renewer has finished: nothing of it renews or writes the
// directory after (guard TestRunStopJoinsTheRenewer). After a final
// refusal the certificate is still presented, the relay refuses it and the
// command ends with ErrRefused (Refusal).
func (c *Credential) Run(ctx context.Context, logger *slog.Logger) (stop func()) {
	if logger == nil {
		logger = slog.Default()
	}
	c.runMu.Lock()
	if c.holders == 0 {
		rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		done := make(chan struct{})
		c.stopRenew, c.renewed = cancel, done
		go func() {
			defer close(done)
			c.renew(rctx, logger)
		}()
	}
	c.holders++
	c.runMu.Unlock()
	c.running.Store(true)
	var once sync.Once
	release := func() {
		once.Do(func() {
			c.runMu.Lock()
			c.holders--
			last, cancel, done := c.holders == 0, c.stopRenew, c.renewed
			c.runMu.Unlock()
			if last {
				cancel()
				<-done
			}
		})
	}
	unwatch := context.AfterFunc(ctx, release)
	return func() {
		unwatch()
		release() // waits for a release the context's end began
	}
}

// Renewing: Run started renewing the certificate in this process.
func (c *Credential) Renewing() bool { return c.running.Load() }

// RenewHTTP is the client renewals use.
func RenewHTTP() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: relayoutage.Throttled(nil)}
}

func (c *Credential) renew(ctx context.Context, logger *slog.Logger) {
	loop := machinecert.Loop{
		Renew: func(ctx context.Context, cur *machinecert.Cert) (*machinecert.Cert, error) {
			return c.renewOnce(ctx, cur, logger)
		},
		Save: func(*machinecert.Cert) error { return nil }, // renewOnce saved it
	}
	c.mu.Lock()
	cur := c.s.Cert
	c.mu.Unlock()
	if err := loop.Run(ctx, &cur); err != nil && ctx.Err() == nil {
		// A warning: the command's own error (Refusal) is the one line
		// that names the way out.
		var refused *machinecert.RefusedError
		status := 0
		if errors.As(err, &refused) {
			status = refused.Status
		}
		logger.Warn("this machine's sign-in was refused; its next connection to the relay ends the command", "reason", ErrRefused.Error(), "status", status)
	}
}

// renewOnce renews the certificate once, under mu, and saves it; from is
// the certificate the caller holds (nil: the saved one): a newer one saved
// since (a handshake's renewal, or Run's) is answered as it is. A final
// refusal marks the credential refused.
func (c *Credential) renewOnce(ctx context.Context, from *machinecert.Cert, logger *slog.Logger) (*machinecert.Cert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Another renewal went through while this one waited for mu: a
	// handshake's (from nil) needs only an unexpired certificate, Run's
	// one newer than its own (guard
	// TestExpiredCertificateRenewsOnceForConcurrentHandshakes: renewing
	// again drew 409 renew_too_early).
	if (from != nil && c.s.NotAfter.After(from.NotAfter)) || (from == nil && time.Now().Before(c.s.NotAfter)) {
		saved := c.s.Cert
		return &saved, nil
	}
	cur := c.s.Cert
	client := &machinecert.Client{BaseURL: c.s.BaseURL, HTTP: RenewHTTP()}
	next, err := client.Renew(ctx, &cur, c.key)
	if err != nil {
		var refused *machinecert.RefusedError
		if errors.As(err, &refused) && refused.Final() {
			c.reason.Store(int32(ReasonOf(err)))
			c.refused.Store(true)
			return nil, err
		}
		// each attempt, hours ahead of the expiry (guard TestRenewalFailureIsLoggedWithTheTimeLeft)
		logger.Warn("could not renew this machine's sign-in yet (the relay does not answer); retrying, nothing to do", "machine", c.id, "error", err, "expires_in", time.Until(cur.NotAfter).Truncate(time.Second), "not_after", cur.NotAfter)
		return nil, err
	}
	if err := c.save(next, logger); err != nil {
		return nil, err
	}
	return next, nil
}

// save (under mu) presents next from now on and writes it to the directory, only
// while the directory still holds this process's pair: after
// `nfltr config login` put another machine's key or certificate there, a
// long-running process renewing its own certificate must not write it over
// the new pair (the certificate on disk would no longer match the key, and
// every process of the machine would fail its handshake). Then the renewal
// is kept in memory only, and logged.
// ponytail: check then rename, not a lock; login racing a renewal within
// that window is the residue.
func (c *Credential) save(next *machinecert.Cert, logger *slog.Logger) error {
	s := *c.s
	s.Cert = *next
	if err := c.ownsDir(); err != nil {
		logger.Error("machine certificate renewed in memory only: the config directory now holds another machine's credential", "machine", next.MachineID, "dir", c.dir, "err", err)
	} else if err := s.Store(c.dir); err != nil {
		return err
	}
	c.s = &s
	t := next.TLS(c.key)
	c.cur.Store(&t)
	logger.Info("machine certificate renewed", "machine", next.MachineID, "not_after", next.NotAfter)
	return nil
}

// ownsDir: the directory's key (when this process loaded it from there,
// not machinecert.KeyEnv) and its certificate are still this process's key's.
func (c *Credential) ownsDir() error {
	if os.Getenv(machinecert.KeyEnv) == "" {
		k, err := machinecert.LoadKey(machinecert.KeyPath(c.dir))
		if err != nil {
			return err
		}
		if !k.Equal(c.key) {
			return errors.New(machinecert.KeyPath(c.dir) + " is another key")
		}
	}
	s, err := machinecert.Load(c.dir)
	if err != nil {
		return err
	}
	if pub, ok := s.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&c.key.PublicKey) {
		return errors.New(machinecert.CertPath(c.dir) + " is another machine's certificate (" + s.MachineID + ")")
	}
	return nil
}
