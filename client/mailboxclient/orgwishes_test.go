// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package mailboxclient

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The root's machine reads the pending wishes and drops one it handled.
func TestOrgWishes(t *testing.T) {
	dropped := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/org-wishes/o-1":
			_, _ = w.Write([]byte(`{"wishes":[{"id":"w1","act":"revoke","name":"web-1","serial":"ab","at":"2026-11-21T10:00:00Z"}]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/org-wishes/o-1/w1":
			dropped = "w1"
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := Client{ProxyURL: srv.URL}
	ws, err := c.OrgWishes(t.Context(), "o-1")
	if err != nil || len(ws) != 1 || ws[0].Act != "revoke" || ws[0].Name != "web-1" || ws[0].Serial != "ab" {
		t.Fatalf("wishes: %+v, %v", ws, err)
	}
	if ws, err := c.OrgWishes(t.Context(), "o-2"); err != nil || ws != nil {
		t.Fatalf("none: %+v, %v", ws, err)
	}
	if err := c.DropOrgWish(t.Context(), "o-1", "w1"); err != nil || dropped != "w1" {
		t.Fatalf("drop: %v (%q)", err, dropped)
	}
	if err := c.DropOrgWish(t.Context(), "o-1", "gone"); err != nil {
		t.Fatalf("a wish already gone: %v", err)
	}
}

// A person act's request carries its person, role and who asked; its
// result is posted once, and a second (or an expired one's) is a 404.
func TestOrgWishRequestAndResult(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"wishes":[{"id":"r1","act":"invite","email":"lee@acme.com","role":"admin","by":"ana@acme.com","at":"2026-11-29T10:00:00Z"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/org-wishes/o-1/r1" && len(got) == 0:
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			got = append(got, b["state"]+"|"+b["error"])
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"code":5,"message":"no such request pending"}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := Client{ProxyURL: srv.URL}
	ws, err := c.OrgWishes(t.Context(), "o-1")
	if err != nil || len(ws) != 1 || ws[0].Email != "lee@acme.com" || ws[0].Role != "admin" || ws[0].By != "ana@acme.com" {
		t.Fatalf("request: %+v, %v", ws, err)
	}
	if err := c.ReportOrgWish(t.Context(), "o-1", "r1", ResultFailed, "declined"); err != nil || len(got) != 1 || got[0] != "failed|declined" {
		t.Fatalf("report: %v %q", err, got)
	}
	var e *Error
	if err := c.ReportOrgWish(t.Context(), "o-1", "r1", ResultDone, ""); !errors.As(err, &e) || e.HTTPStatus != http.StatusNotFound {
		t.Fatalf("a second report: %v", err)
	}
}
