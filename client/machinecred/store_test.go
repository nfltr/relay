// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecred

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nfltr/relay/client/machinecert"
)

// messageSigner signs only whole messages, as WebCrypto and a phone's key
// store do; its Sign(digest) errors.
type messageSigner struct{ k *ecdsa.PrivateKey }

func (m messageSigner) Public() crypto.PublicKey { return m.k.Public() }

func (messageSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signs messages only")
}

func (m messageSigner) SignMessage(r io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(r, m.k, h[:])
}

// memStore is a Store outside the file system, as a browser's or a
// phone's would be.
type memStore struct {
	s    *machinecert.Saved
	key  crypto.Signer
	puts int
}

func (m *memStore) Get() (*machinecert.Saved, crypto.Signer, error) {
	s := *m.s
	return &s, m.key, nil
}

func (m *memStore) Put(s *machinecert.Saved, key crypto.Signer) error {
	m.s, m.puts = s, m.puts+1
	if key != nil {
		m.key = key
	}
	return nil
}

// TestCredentialOfAStoreWithAMessageSigner: a credential whose key only
// signs messages, kept in a Store that is no directory, renews its expired
// certificate before the handshake and puts the new one into the store.
func TestCredentialOfAStoreWithAMessageSigner(t *testing.T) {
	k, _ := machinecert.NewKey()
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		_ = json.NewEncoder(w).Encode(map[string]any{"machine_id": "m-aaaa", "chain": certPEM(t, k, now, now.Add(24*time.Hour))})
	}))
	t.Cleanup(relay.Close)
	old := time.Now().Add(-31 * 24 * time.Hour)
	cert, err := machinecert.ParseCert([]byte(certPEM(t, k, old, old.Add(24*time.Hour))))
	if err != nil {
		t.Fatal(err)
	}
	cert.MachineID = "m-aaaa"
	st := &memStore{s: &machinecert.Saved{Cert: *cert, RelayHost: "127.0.0.1", BaseURL: relay.URL}, key: messageSigner{k}}
	c, err := FromStore(st)
	if err != nil {
		t.Fatal(err)
	}
	if c.KeyPEM() != "" {
		t.Fatal("KeyPEM of a key that cannot leave its signer")
	}
	got, err := c.TLSConfig(nil).GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil || !time.Now().Before(got.Leaf.NotAfter) || got.PrivateKey != st.key {
		t.Fatalf("handshake certificate: %v", err)
	}
	if st.puts != 1 || !st.s.Leaf.Equal(got.Leaf) {
		t.Fatalf("%d puts, want the renewed certificate put once", st.puts)
	}
}
