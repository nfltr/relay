// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/nfltr/relay/client/mailboxclient"
)

// TestCrossDirectReachesTheVendor: an approver's machine of o-c puts a
// direct grant for request r-1 of vendor o-v in a broadcast it holds
// (orgpki.VendorGrantMailbox); the vendor's machine reads it, with the
// issuer beside it, as a member: no issuer runs. Another request's box is
// empty.
func TestCrossDirectReachesTheVendor(t *testing.T) {
	r := newRelay()
	approver, vendor := newShared(r, mailboxclient.ShareHolder), newShared(r, mailboxclient.ShareMember)
	vendor.mu, vendor.kinds = approver.mu, approver.kinds // one relay's kinds
	sa, iss := []byte(`{"body":"e30="}`), mustCert(t, selfSigned(t))
	if err := SendCrossDirect(t.Context(), approver, "o-c", "o-v", "r-1", sa, iss.Raw, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, grants, err := CrossDirect(t.Context(), vendor, "o-c", "o-v", "r-1")
	if err != nil || got == nil || !got.Equal(iss) || len(grants) != 1 || !bytes.Equal(grants[0], sa) {
		t.Fatalf("issuer %v, grants %q, %v", got, grants, err)
	}
	if _, grants, err := CrossDirect(t.Context(), vendor, "o-c", "o-v", "r-2"); err != nil || len(grants) != 0 {
		t.Fatalf("another request's box: %q, %v", grants, err)
	}
}

// selfSigned is a certificate standing in for the customer's issuer's.
func selfSigned(t *testing.T) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
