// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// messageSigner holds its key as a browser's WebCrypto or a phone's
// key store does: it signs whole messages (SHA-256 inside, ASN.1 out)
// and refuses a digest.
type messageSigner struct{ k *ecdsa.PrivateKey }

func (m messageSigner) Public() crypto.PublicKey { return m.k.Public() }

func (messageSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signs messages only")
}

func (m messageSigner) SignMessage(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("SHA-256 only")
	}
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(r, m.k, h[:])
}

func newMessageSigner(t *testing.T) messageSigner {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return messageSigner{k}
}

// TestMessageOnlySignerEnrolsConnectsAndRotates: a key that signs only
// messages (design mobile-web-client.md section 3) enrols, renews, is the
// certificate of a mutual TLS connection (TLS 1.3 and 1.2), and rotates to
// a new key with its proof: no protocol change, only the key's type.
func TestMessageOnlySignerEnrolsConnectsAndRotates(t *testing.T) {
	srv, ca, _ := fakeAccounts(t)
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	key := newMessageSigner(t)
	cert, err := c.Enrol(t.Context(), "c1", "", "", key)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if cert, err = c.Renew(t.Context(), cert, key); err != nil {
		t.Fatalf("renew: %v", err)
	}
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		mutualTLS(t, ca, cert.TLS(key), v)
	}
	next := newMessageSigner(t)
	rotated, err := c.Rotate(t.Context(), cert, key, next)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if !rotated.Leaf.PublicKey.(*ecdsa.PublicKey).Equal(next.Public()) {
		t.Fatal("the rotated certificate is not the new key's")
	}
	mutualTLS(t, ca, rotated.TLS(next), tls.VersionTLS13)
}

// mutualTLS opens a TLS connection of version v presenting cert to a
// server that requires a client certificate of ca.
func mutualTLS(t *testing.T, ca *x509.Certificate, cert tls.Certificate, v uint16) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || !r.TLS.PeerCertificates[0].Equal(cert.Leaf) {
			http.Error(w, "no client certificate", http.StatusUnauthorized)
		}
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: v, MaxVersion: v}
	srv.StartTLS()
	defer srv.Close()
	hc := srv.Client()
	tr := hc.Transport.(*http.Transport)
	tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	tr.TLSClientConfig.MaxVersion = v
	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatalf("TLS %x: %v", v, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("TLS %x: %s", v, resp.Status)
	}
}
