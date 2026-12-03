// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaytrust_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/relaytrust"
)

const hybridReason = "nfltr requires TLS 1.3 with the hybrid key exchange X25519MLKEM768"

// handshake runs one TLS handshake over a pipe: client cfg against server
// cfg; it returns each side's error and the group they agreed on.
func handshake(t *testing.T, client, server *tls.Config) (cerr, serr error, group tls.CurveID) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	done := make(chan error, 1)
	go func() {
		s := tls.Server(b, server)
		err := s.Handshake()
		if err != nil {
			_ = b.Close()
		}
		done <- err
	}()
	c := tls.Client(a, client)
	cerr = c.Handshake()
	if cerr != nil {
		_ = a.Close()
	} else {
		group = c.ConnectionState().CurveID
	}
	return cerr, <-done, group
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "peer"}, DNSNames: []string{"peer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestRequireHybrid: two sides with RequireHybrid agree on X25519MLKEM768;
// a classical-only or TLS 1.2 peer, on either side, is refused, and
// ExplainHybrid says why on both sides.
func TestRequireHybrid(t *testing.T) {
	cert := selfSigned(t)
	server := func() *tls.Config { return &tls.Config{Certificates: []tls.Certificate{cert}} }
	client := func() *tls.Config { return &tls.Config{InsecureSkipVerify: true, ServerName: "peer"} } // #nosec G402 -- a test's own certificate

	cerr, serr, group := handshake(t, relaytrust.RequireHybrid(client()), relaytrust.RequireHybrid(server()))
	if cerr != nil || serr != nil || group != tls.X25519MLKEM768 {
		t.Fatalf("hybrid both sides: client %v, server %v, group %v", cerr, serr, group)
	}

	classical := func(c *tls.Config) *tls.Config {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		return c
	}
	tls12 := func(c *tls.Config) *tls.Config { c.MaxVersion = tls.VersionTLS12; return c }
	cases := []struct {
		name           string
		client, server *tls.Config
		hybridClient   bool // the client requires it; else the server
	}{
		{"classical server", relaytrust.RequireHybrid(client()), classical(server()), true},
		{"TLS 1.2 server", relaytrust.RequireHybrid(client()), tls12(server()), true},
		{"classical client", classical(client()), relaytrust.RequireHybrid(server()), false},
		{"TLS 1.2 client", tls12(client()), relaytrust.RequireHybrid(server()), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cerr, serr, _ := handshake(t, c.client, c.server)
			if cerr == nil || serr == nil {
				t.Fatalf("accepted: client %v, server %v", cerr, serr)
			}
			// The side that requires the hybrid exchange says why.
			hybridSide := serr
			if c.hybridClient {
				hybridSide = cerr
			}
			if got := relaytrust.ExplainHybrid(hybridSide); !strings.Contains(got.Error(), hybridReason) {
				t.Errorf("refusal %q does not say why", got)
			}
		})
	}
	if err := relaytrust.ExplainHybrid(net.ErrClosed); err != net.ErrClosed {
		t.Errorf("another error changed: %v", err)
	}
}

// TestTransportRequiresHybrid: the relay's HTTP transport, pinned or not,
// requires the hybrid key exchange.
func TestTransportRequiresHybrid(t *testing.T) {
	for _, pin := range []string{"", strings.Repeat("ab", 32)} {
		c := relaytrust.Transport(pin).(*http.Transport).TLSClientConfig
		if c.MinVersion != tls.VersionTLS13 || len(c.CurvePreferences) != 1 || c.CurvePreferences[0] != tls.X25519MLKEM768 {
			t.Errorf("pin %q: min version %x, groups %v", pin, c.MinVersion, c.CurvePreferences)
		}
	}
}
