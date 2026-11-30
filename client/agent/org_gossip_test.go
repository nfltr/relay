// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgaudit"
	"github.com/nfltr/relay/client/orggossip"
	"github.com/nfltr/relay/proto/pb"
	"github.com/nfltr/relay/proto/wire/dataplane"
)

// gossipOrg is a fakeOrg that runs the session's head exchange: it holds
// a head and takes a peer's CRL of issuers; taking "revoke-all" revokes
// every client (as a newer CRL of issuers listing their issuer would).
type gossipOrg struct {
	*fakeOrg
	head string
	took [][]byte
}

func (g *gossipOrg) Gossip() orggossip.Gossip            { return orggossip.Gossip{Head: g.head, N: 1} }
func (g *gossipOrg) GossipLines(string, uint64) [][]byte { return nil }
func (g *gossipOrg) TakeGossip(_ [][]byte, iss, _ []byte) (bool, error) {
	g.took = append(g.took, iss)
	if string(iss) == "revoke-all" {
		g.allow = nil
		return true, nil
	}
	return false, nil
}

// clientGossip is a client's side: its head and CRL of issuers.
type clientGossip struct{ g orggossip.Gossip }

func (c clientGossip) Gossip() orggossip.Gossip                          { return c.g }
func (c clientGossip) GossipLines(string, uint64) [][]byte               { return nil }
func (c clientGossip) TakeGossip([][]byte, []byte, []byte) (bool, error) { return false, nil }

// gossipSession opens l's db with a client offering the head exchange
// (BindServiceTLSGossip) and runs it with cg, then one echo.
func gossipSession(t *testing.T, l *linkSessions, pool *x509.CertPool, cert tls.Certificate, cg orggossip.Gossiper) error {
	t.Helper()
	s, c := sessionPair(t)
	h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "db", E2Ee: true, Answer: true})
	if err != nil {
		t.Fatal(err)
	}
	go l.accept("", h, s)
	if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
		return fmt.Errorf("answer %v, %v", a, err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "web.org.internal", Certificates: []tls.Certificate{cert}}
	BindServiceTLSGossip(cfg, MachineALPN("web", "db"))
	tc := tls.Client(c, cfg)
	t.Cleanup(func() { _ = tc.Close() })
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		return err
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != MachineALPN("web", "db")+orggossip.GossipALPNSuffix {
		return fmt.Errorf("negotiated %q, not the head exchange", p)
	}
	if _, err := orggossip.ExchangeHeads(tc, cg, false, nil); err != nil {
		return err
	}
	if _, err := io.WriteString(tc, "ping\n"); err != nil {
		return err
	}
	buf := make([]byte, 5)
	_, err = io.ReadFull(tc, buf)
	return err
}

// A serving machine whose Org exchanges heads (orggossip.Gossiper) runs the
// exchange with a client that offers it, takes what the client carries,
// and refuses the session before its first byte when that ends the
// client's admission (moat row 19: a CRL of issuers the relay withheld,
// carried by the client); a client that does not offer it is served as
// before (mutant no-gossip-recheck).
func TestOrgSessionHeadExchange(t *testing.T) {
	o := newTestOrg(t)
	g := &gossipOrg{fakeOrg: o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), head: "h1"}
	l := orgSessions(t, g, "db")
	cli := o.machine(t, "cli", []string{"db"}, time.Hour, false)
	if _, err := orgSessionTo(t, l, "db", o.pool, &cli); err != nil {
		t.Fatalf("a client of an older release (no head exchange): %v", err)
	}
	if err := gossipSession(t, l, o.pool, cli, clientGossip{orggossip.Gossip{Head: "h1", N: 1}}); err != nil {
		t.Fatalf("equal heads: %v", err)
	}
	if err := gossipSession(t, l, o.pool, cli, clientGossip{orggossip.Gossip{Head: "h1", N: 1, Issuers: []byte("newer")}}); err != nil {
		t.Fatalf("a CRL of issuers that refuses nothing: %v", err)
	}
	err := gossipSession(t, l, o.pool, cli, clientGossip{orggossip.Gossip{Head: "h1", N: 1, Issuers: []byte("revoke-all")}})
	if !errors.Is(err, orggossip.ErrGossipRefused) {
		t.Fatalf("the session whose exchange revoked its client: %v", err)
	}
	if len(g.took) != 2 {
		t.Fatalf("the server took %d exchanges, want 2", len(g.took))
	}
}

// vendorOrg is a gossipOrg of organisation "customer" that admits a client
// only once it took the client's organisation from the head exchange
// (orggossip.VendorTaker; before: orggossip.ErrVendorUnheld), and audits.
type vendorOrg struct {
	*gossipOrg
	took    bool
	takeErr error
	opened  []string
}

func (v *vendorOrg) Gossip() orggossip.Gossip {
	return orggossip.Gossip{Head: v.head, N: 1, Org: "customer"}
}
func (v *vendorOrg) TakeVendor(org string, _ orggossip.Gossip, p orggossip.VendorProof) error {
	if v.takeErr != nil {
		return v.takeErr
	}
	v.took = org == "vendor" && string(p.Root) == "vendor-root"
	return nil
}
func (v *vendorOrg) CheckClient(certs []*x509.Certificate, services []string, now time.Time) (time.Time, error) {
	if !v.took {
		return time.Time{}, orggossip.ErrVendorUnheld
	}
	return v.gossipOrg.CheckClient(certs, services, now)
}
func (v *vendorOrg) Audit(certs []*x509.Certificate, service string, _ []string, _ time.Time) (func(orgaudit.End), error) {
	v.opened = append(v.opened, certs[0].Subject.CommonName+"/"+service)
	return func(orgaudit.End) {}, nil
}
func (v *vendorOrg) AuditRefused([]*x509.Certificate, string, error, time.Time) {}

// clientVendor is a vendor's engineer's side: its organisation's head and
// its proof.
type clientVendor struct{ clientGossip }

func (clientVendor) VendorProof() orggossip.VendorProof {
	return orggossip.VendorProof{Root: []byte("vendor-root")}
}

// A vendor's engineer whose organisation the serving machine does not
// hold yet (phase 2 step 2): the handshake passes, the head exchange
// brings its organisation, then the client is checked and its record
// written before the first byte; a proof the machine refuses refuses the
// session with no record; a client that does not offer the exchange is
// refused at the handshake.
func TestOrgVendorAdmittedAfterTheHeadExchange(t *testing.T) {
	o := newTestOrg(t)
	cli := o.machine(t, "cli", []string{"db"}, time.Hour, false)
	newServer := func() (*vendorOrg, *linkSessions) {
		g := &gossipOrg{fakeOrg: o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), head: "h1"}
		g.allow = []string{"db"}
		v := &vendorOrg{gossipOrg: g}
		return v, orgSessions(t, v, "db")
	}
	eng := clientVendor{clientGossip{orggossip.Gossip{Head: "v1", N: 1, Org: "vendor"}}}
	v, l := newServer()
	if err := gossipSession(t, l, o.pool, cli, eng); err != nil || !v.took || len(v.opened) != 1 {
		t.Fatalf("the vendor's engineer: %v, took %v, records %v", err, v.took, v.opened)
	}
	v, l = newServer()
	v.takeErr = errors.New("no grant names organisation vendor")
	if err := gossipSession(t, l, o.pool, cli, eng); !errors.Is(err, orggossip.ErrGossipRefused) || len(v.opened) != 0 {
		t.Fatalf("a proof refused: %v, records %v", err, v.opened)
	}
	v, l = newServer()
	if _, err := orgSessionTo(t, l, "db", o.pool, &cli); err == nil || v.took {
		t.Fatalf("a client without the head exchange: %v", err)
	}
}
