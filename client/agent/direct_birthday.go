// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"
)

// Birthday probing for a pair with exactly one endpoint-dependent
// (symmetric) NAT (nfltr docs/decisions/hardnat-2026-11-25.md technique 3,
// spec/Birthday.tla). Prior art: Tailscale "How NAT traversal works" (the
// birthday paradox, 256 sockets x 1024 probes), RFC 4787 (EIM, EDM), RFC
// 5780 4.3 (the mapping test from a second observer). The hard side opens
// birthdayAux auxiliary sockets, each probing the easy side's addresses
// once, so its NAT gives each a port of its own toward them; the easy
// side sends at most birthdayProbes tagged probes from its endpoint to the
// hard side's offered address at random ports, birthdayRate a second. A
// probe that hits one of those ports passes the hard side's NAT; the
// connection runs on that auxiliary socket, and every other one closes.
// The probes carry the exchange's tag (direct_prflx.go); who answers is
// still the punch's certificate check and the path tokens
// (BIND:direct.cert, BIND:direct.token).
const (
	birthdayAux    = 256  // K
	birthdayProbes = 1024 // N
	birthdayTick   = 10 * time.Millisecond
	birthdayRate   = 10               // probes per tick: 1000 a second
	birthdayEvery  = 10 * time.Minute // at most one spray per pair this often
)

// Spray roles in the client's candidates (directCandidates.Spray): the
// side whose NAT is endpoint dependent, which opens the auxiliary sockets;
// the other sprays.
const (
	sprayAgentHard  = "agent"
	sprayClientHard = "client"
)

// EDM states of an endpoint's NAT (DirectEndpoint.edm): measured once two
// observers answered QAD on the endpoint's socket.
const (
	edmUnknown int32 = iota
	edmEasy
	edmHard
)

// secondObserver is the relay's second QAD observer: its agent-link QUIC
// port + 1 (relay-server agent_link.quic.qad2; RFC 5780's alternate
// port). "" when addr has no port.
func secondObserver(addr string) string {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n >= 65535 {
		return ""
	}
	return net.JoinHostPort(h, strconv.Itoa(n+1))
}

// measureEDM asks the second observer of the relay at addr (tc its TLS)
// for the socket's address and records whether it differs from first,
// the relay's own answer. No answer leaves the state as it was.
func (e *DirectEndpoint) measureEDM(ctx context.Context, addr string, tc *tls.Config, first netip.AddrPort) {
	if !first.IsValid() {
		return
	}
	e.lastQAD.Store(&first)
	second := secondObserver(addr)
	if second == "" {
		return
	}
	a, err := e.QAD(ctx, second, tc)
	if err != nil {
		return
	}
	if a == first {
		e.edm.Store(edmEasy)
	} else {
		e.edm.Store(edmHard)
	}
}

// edmOf is the endpoint's EDM as the control messages carry it: nil
// when unknown.
func (e *DirectEndpoint) edmOf() *bool {
	switch e.edm.Load() {
	case edmEasy:
		f := false
		return &f
	case edmHard:
		t := true
		return &t
	}
	return nil
}

// NAT kinds of an end, as path events' NAT pairs name them: easy (one
// mapping for every destination), hard (a mapping per destination: the
// two observers answered differently), unknown (no second answer yet).
const (
	NATEasy    = "easy"
	NATHard    = "hard"
	NATUnknown = "unknown"
)

func natKind(edm *bool) string {
	switch {
	case edm == nil:
		return NATUnknown
	case *edm:
		return NATHard
	}
	return NATEasy
}

// natPair is the pair label of ends whose EDMs are a and b (edmOf),
// unordered: "easy-hard" either way round, so at most six values
// (TestNATPairSixValues).
func natPair(a, b *bool) string {
	x, y := natKind(a), natKind(b)
	if x > y {
		x, y = y, x
	}
	return x + "-" + y
}

// sprayRole is the role of a spray between ends whose EDMs are mine and
// theirs (the client's and the agent's): only when both are known and
// exactly one is hard (Birthday.tla SprayOnlyEasyHard); "" none.
func sprayRole(client, agent *bool) string {
	switch {
	case client == nil || agent == nil || *client == *agent:
		return ""
	case *agent:
		return sprayAgentHard
	default:
		return sprayClientHard
	}
}

// sprayTarget reads the peer's reflexive address as its control message
// named it (the offer's or the client's candidates' Reflexive, the
// peer's last QAD answer): a unicast address and port, never a broadcast,
// multicast or unspecified one, which would reach third parties; never
// one a probe named (SprayOnlyPeer). The easy side sprays its IP; the
// hard side's auxiliary sockets probe it.
func (e *DirectEndpoint) sprayTarget(s string) (netip.AddrPort, bool) {
	a, err := e.candidate(s)
	return a, err == nil
}

// reflexiveOf is the endpoint's last QAD answer from its relay, as the
// spray's control messages carry it ("" none yet).
func (e *DirectEndpoint) reflexiveOf() string {
	if a := e.lastQAD.Load(); a != nil {
		return a.String()
	}
	return ""
}

// spray sends at most n tagged probes from the endpoint to ip at random
// ports (1024-65535), rate per tick, until ctx ends (Birthday.tla Spray:
// SprayBound, SprayOnlyPeer). It returns how many it sent.
func (e *DirectEndpoint) spray(ctx context.Context, ip netip.Addr, tag []byte, n, rate int, tick time.Duration, tr birthdayTrace) int {
	b := append([]byte{0}, tag...)
	t := time.NewTicker(tick)
	defer t.Stop()
	sent := 0
	for sent < n {
		for i := 0; i < rate && sent < n; i++ {
			if ctx.Err() != nil {
				return sent
			}
			a := netip.AddrPortFrom(ip, e.guess())
			tr.spray(a.Addr().String(), int(a.Port()), n, rate)
			_, _ = e.tr.WriteTo(b, net.UDPAddrFromAddrPort(a))
			sent++
		}
		select {
		case <-ctx.Done():
			return sent
		case <-t.C:
			tr.tick()
		}
	}
	return sent
}

// birthdayKnobs are a test's spray sizes and port choices (zero: the
// design's).
type birthdayKnobs struct {
	k, n    int           // auxiliary sockets, probes
	guess   func() uint16 // the easy side's port guesses (nil: uniform over 1024-65535)
	auxBase int           // the auxiliary sockets' ports: auxBase, auxBase+1... (0: ephemeral)
}

func (e *DirectEndpoint) sprayK() int { return cmp.Or(e.bk.k, birthdayAux) }
func (e *DirectEndpoint) sprayN() int { return cmp.Or(e.bk.n, birthdayProbes) }

func (e *DirectEndpoint) guess() uint16 {
	if e.bk.guess != nil {
		return e.bk.guess()
	}
	var b [2]byte
	_, _ = rand.Read(b[:])                                                // crypto/rand: never fails (Go 1.24+)
	return uint16(1024 + int(binary.BigEndian.Uint16(b[:]))%(65536-1024)) // #nosec G115 -- < 65536
}

// auxSock is one auxiliary socket of the hard side: its own UDP socket
// and quic.Transport, so a connection can run on its NAT mapping.
type auxSock struct {
	pc     net.PacketConn
	tr     *quic.Transport
	port   int // its local port (the trace's name for it)
	once   sync.Once
	closed atomic.Bool
}

func (s *auxSock) close() {
	s.once.Do(func() {
		s.closed.Store(true)
		_ = s.tr.Close()
		_ = s.pc.Close()
	})
}

// auxHit is a tagged probe an auxiliary socket read: from where.
type auxHit struct {
	s    *auxSock
	from netip.AddrPort
}

// auxSet is one spray's auxiliary sockets (Birthday.tla aux, auxOpen).
type auxSet struct {
	socks []*auxSock
	hits  chan auxHit
	tr    birthdayTrace
	mu    sync.Mutex
	won   *auxSock
}

// openAux opens k auxiliary sockets; each reads tagged probes (tag) from
// before its first send, which quic-go needs to hand it non-QUIC packets.
func openAux(k, base int, tag []byte, tr birthdayTrace) (*auxSet, error) {
	s := &auxSet{hits: make(chan auxHit, k), tr: tr}
	for i := range k {
		port := 0
		if base > 0 {
			port = base + i
		}
		pc, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
		if err != nil {
			for _, a := range s.socks {
				a.close()
			}
			return nil, fmt.Errorf("direct path: birthday: auxiliary socket: %w", err)
		}
		a := &auxSock{pc: pc, tr: &quic.Transport{Conn: pc}, port: pc.LocalAddr().(*net.UDPAddr).Port}
		s.socks = append(s.socks, a)
		go s.read(a, tag)
	}
	ports := make([]int, len(s.socks))
	for i, a := range s.socks {
		ports[i] = a.port
	}
	tr.start(ports)
	return s, nil
}

func (s *auxSet) read(a *auxSock, tag []byte) {
	b := make([]byte, 64)
	for {
		n, from, err := a.tr.ReadNonQUICPacket(context.Background(), b)
		if err != nil {
			return
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok || n != probeLen || b[0] != 0 || string(b[1:n]) != string(tag) {
			continue
		}
		s.tr.arrive(a.port)
		select {
		case s.hits <- auxHit{a, ua.AddrPort()}:
		default:
		}
	}
}

// probe sends one tagged probe from every auxiliary socket to each of
// dst: each opens its own mapping toward them.
func (s *auxSet) probe(dst []netip.AddrPort, tag []byte) {
	b := append([]byte{0}, tag...)
	for _, a := range s.socks {
		for _, d := range dst {
			_, _ = a.tr.WriteTo(b, net.UDPAddrFromAddrPort(d))
		}
	}
}

// keep makes a the won socket, the one closeOthers leaves open; false:
// another won already.
func (s *auxSet) keep(a *auxSock) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.won != nil {
		return false
	}
	s.won = a
	return true
}

// closeOthers closes every socket but the won one (every one when none
// won): at a win and at the spray's return (AuxClosed).
func (s *auxSet) closeOthers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.socks {
		if a != s.won && !a.closed.Load() {
			a.close()
			s.tr.closeAux(a.port)
		}
	}
}

// openSockets is how many of the set's sockets are open (tests).
func (s *auxSet) openSockets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.socks {
		if !a.closed.Load() {
			n++
		}
	}
	return n
}

// sprayed guards a pair's spray: at most one per birthdayEvery
// (Birthday.tla's attempt, once per pair per bound).
type sprayed struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// take reports whether key may spray now, and records it.
func (s *sprayed) take(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]time.Time{}
	}
	for k, t := range s.last {
		if now.Sub(t) >= birthdayEvery {
			delete(s.last, k)
		}
	}
	if _, ok := s.last[key]; ok {
		return false
	}
	s.last[key] = now
	return true
}

// sprayKey is the agent's spray limit's key for a dialler with the
// certificate key cert (peerKey) and the spray's target: the certificate;
// with none (an anonymous dialler) the target's address, so anonymous
// diallers do not share one spray, while an address still gets one per
// birthdayEvery whatever port a dialler names for it.
func sprayKey(cert string, target netip.AddrPort) string {
	if cert != "" {
		return "cert " + cert
	}
	return "addr " + target.Addr().String()
}

// peerKey names the peer of a control session c: its leaf certificate's
// SHA-256; "" when it has none.
func peerKey(c any) string {
	s, ok := c.(interface{ ConnectionState() tls.ConnectionState })
	if !ok {
		return ""
	}
	certs := s.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	h := sha256.Sum256(certs[0].Raw)
	return string(h[:])
}

// sprayAux is the hard client's half of a spray: k auxiliary sockets,
// opened and probing the agent's reflexive address (the offer's)
// before the client's candidates go, which the agent sprays on reading.
func (d *DirectClient) sprayAux(reflexive string, tag []byte) (*auxSet, error) {
	a, ok := d.ep.sprayTarget(reflexive)
	if !ok {
		return nil, errors.New("direct path: birthday: no address to probe")
	}
	set, err := openAux(d.ep.sprayK(), d.ep.bk.auxBase, tag, traceBirthday(tag, sprayClientHard, netip.Addr{}))
	if err != nil {
		return nil, err
	}
	set.probe([]netip.AddrPort{a}, tag)
	return set, nil
}

// sprayDial runs the hard client's spray: set's sockets (which probed
// the agent) wait while the agent sprays; the first socket that reads the agent's tagged probe
// dials where it came from on its own transport (Birthday.tla Answer,
// Win). It returns that connection, its socket closing with it; every
// other socket closes at the return (AuxClosed).
func (d *DirectClient) sprayDial(ctx context.Context, set *auxSet, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
	defer set.tr.end()
	defer set.closeOthers()
	heard := map[*auxSock]bool{}
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("direct path: birthday: no probe hit: %w", ctx.Err())
		case h := <-set.hits:
			if heard[h.s] {
				continue // a second hit of a socket whose dial ran
			}
			heard[h.s] = true
			set.tr.learn(h.s.port)
			q, err := quiclink.Punch(ctx, h.s.tr, []netip.AddrPort{h.from}, tc, qc)
			if err != nil {
				continue
			}
			if !set.keep(h.s) {
				_ = q.CloseWithError(quiclink.CodeDone, "another socket won")
				continue
			}
			set.tr.win(h.s.port)
			context.AfterFunc(q.Context(), h.s.close)
			return q, nil
		}
	}
}

// birthday is the agent's half of a spray the client's candidates ask for
// (theirs.Spray) on control session c, tag its probes' tag, reflexive
// the client's reflexive address (theirs.Reflexive): as the hard side (its own NAT endpoint dependent)
// auxiliary sockets that probe the client and serve a direct connection
// on the one the client's spray hits; as the easy side the spray toward
// the client's offered address. Only when this end's own EDM agrees with
// the role and the client sprayed no more than once per birthdayEvery
// (SprayOnlyEasyHard; the client asks only after an attempt ended
// no_answer). The returned stop ends it at the exchange's end: every
// auxiliary socket without a connection closes (AuxClosed), the spray
// stops.
func (d *directServer) birthday(c net.Conn, role, reflexive string, tag []byte) (stop func()) {
	edm := d.ep.edm.Load()
	switch {
	case role == sprayAgentHard && edm == edmHard:
	case role == sprayClientHard && edm == edmEasy:
	default:
		return func() {}
	}
	peer, ok := d.ep.sprayTarget(reflexive)
	if !ok || !d.sprays.take(sprayKey(peerKey(c), peer), time.Now()) {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	if role == sprayClientHard {
		ip := peer.Addr()
		tr := traceBirthday(tag, sprayClientHard, ip)
		done := make(chan struct{})
		go func() {
			defer close(done)
			d.ep.spray(ctx, ip, tag, d.ep.sprayN(), birthdayRate, birthdayTick, tr)
		}()
		return func() { cancel(); <-done; tr.ret(); tr.end() }
	}
	tr := traceBirthday(tag, sprayAgentHard, netip.Addr{})
	set, err := openAux(d.ep.sprayK(), d.ep.bk.auxBase, tag, tr)
	if err != nil {
		cancel()
		tr.end()
		return func() {}
	}
	set.probe([]netip.AddrPort{peer}, tag)
	_ = json.NewEncoder(c).Encode(directCandidates{Aux: true}) // the client sprays once it reads this
	done := make(chan struct{})
	go func() {
		defer close(done)
		served := map[*auxSock]bool{}
		b := append([]byte{0}, tag...)
		for {
			select {
			case <-ctx.Done():
				return
			case h := <-set.hits:
				// The answer: the client learns this socket's address
				// (peer-reflexive) and dials it; the socket serves it.
				if !served[h.s] { // listening before the answer: the client dials on reading it
					served[h.s] = true
					set.tr.learn(h.s.port)
					d.serveAux(set, h.s)
				}
				_, _ = h.s.tr.WriteTo(b, net.UDPAddrFromAddrPort(h.from))
			}
		}
	}()
	return func() { cancel(); <-done; set.closeOthers(); tr.ret(); tr.end() }
}

// serveAux serves direct connections on auxiliary socket a, as the
// endpoint's own listener does: the first one makes a the spray's won
// socket (every other closes at the exchange's end, after the client's
// dial came up: Birthday.tla CloseAux after Win); a closes once that
// connection ended.
func (d *directServer) serveAux(set *auxSet, a *auxSock) {
	var node *quiclink.Node
	served := func(q *quic.Conn) (string, error) {
		if !set.keep(a) {
			return "", errors.New("direct path: birthday: another socket won")
		}
		context.AfterFunc(q.Context(), func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = node.Drain(ctx)
			a.close()
		})
		return d.servedPeer(q)
	}
	n, err := quiclink.New(quiclink.Config{Transport: a.tr, TLS: d.listenTLS(), ServedPeer: served,
		Liveness: link.LivenessFast, Datagrams: true, Window: tcpDataWindow, MaxWindow: directMaxWindow})
	if err != nil {
		return
	}
	node = n
	go func() { _ = n.Serve(d.acceptDirect) }()
}

// sprayPair is a hard client's punch toward p: sprayDial on its
// auxiliary sockets (opened before the candidates went), bounded as a
// punch, and the connection's exporter kept for the tokens (dialPair's).
func (d *DirectClient) sprayPair(ctx context.Context, p *directPair, set *auxSet) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.punchBound)
	defer cancel()
	q, err := d.sprayDial(ctx, set, d.punchTLS(p), d.node.QUICConfig())
	if err != nil {
		return nil, err
	}
	qk, err := quicKey(q)
	if err != nil {
		_ = q.CloseWithError(quiclink.CodeDone, "no exporter")
		return nil, err
	}
	p.qk = qk
	return q, nil
}

// sprayToPair is an easy client's punch toward a hard agent: the punch
// (dialPair), which dials every address a tagged answer names, while the
// endpoint sprays the agent's offered address once the agent said its
// auxiliary sockets probed (auxReady). The spray stops before it returns.
func (d *DirectClient) sprayToPair(ctx context.Context, p *directPair, reflexive string, learned <-chan netip.AddrPort, auxReady <-chan struct{}, tag []byte) (*quic.Conn, error) {
	a, ok := d.ep.sprayTarget(reflexive)
	if !ok {
		return d.dialPair(ctx, p, learned)
	}
	ip := a.Addr()
	tr := traceBirthday(tag, sprayAgentHard, ip)
	defer tr.end()
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-auxReady:
		case <-sctx.Done():
			return
		}
		d.ep.spray(sctx, ip, tag, d.ep.sprayN(), birthdayRate, birthdayTick, tr)
	}()
	q, err := d.dialPair(ctx, p, learned)
	cancel()
	<-done
	if err == nil {
		if a, aerr := netip.ParseAddrPort(q.RemoteAddr().String()); aerr == nil && !slices.Contains(p.cands, a) {
			tr.win(int(a.Port()))
		}
	}
	return q, err
}
