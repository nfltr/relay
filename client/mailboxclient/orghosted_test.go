// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package mailboxclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nfltr/relay/client/orghosted"
)

// The hosted signer's version is a copy route like the CRL's.
func TestOrgHostedVersion(t *testing.T) {
	testOrgCopy(t, "/api/v1/org-hosted/o-1/version", Client.OrgHostedVersion, Client.PutOrgHostedVersion)
}

// The delegate key and a renewal round trip; a key that is not Ed25519 is
// an error.
func TestOrgHostedDelegateAndRenew(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/org-hosted/o-1/delegate":
			_ = json.NewEncoder(w).Encode(orghosted.Key{Delegate: key})
		case "POST /api/v1/org-hosted/o-1/renew":
			var q orghosted.Cert
			if json.NewDecoder(r.Body).Decode(&q) != nil || len(q.Chain) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(orghosted.Cert{Cert: append([]byte("new-"), q.Cert...)})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := Client{ProxyURL: srv.URL, Token: "tok", HTTP: srv.Client()}
	ctx := context.Background()
	if k, err := c.OrgHostedDelegate(ctx, "o-1"); err != nil || !bytes.Equal(k, key) {
		t.Fatalf("delegate: %x %v", k, err)
	}
	if got, err := c.OrgHostedRenew(ctx, "o-1", []byte("cur"), [][]byte{[]byte("iss")}); err != nil || string(got) != "new-cur" {
		t.Fatalf("renew: %q %v", got, err)
	}
	key = key[:5]
	if _, err := c.OrgHostedDelegate(ctx, "o-1"); err == nil {
		t.Fatal("a short key was taken")
	}
	if _, err := c.OrgHostedRenew(ctx, "o-2", []byte("cur"), nil); err == nil {
		t.Fatal("a 404 was no error")
	}
}
