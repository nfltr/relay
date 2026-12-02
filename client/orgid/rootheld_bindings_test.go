// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The verifier's bindings of spec/proverif/rootheld.pv (lane RH2; nfltr
// docs/decisions/root-held-membership-2026-11-28.md section 2): a member
// only for exactly the session's key (rh.memberkey), a grant only by an
// approval under a key the log binds to the approver the root named
// (rh.apprmember, rh.apprpol), over the whole request (rh.apprall), for
// the client's principal and the service opened (rh.grantwho,
// rh.grantsvc), never by an issuer's signature (rh.nogrant), and the
// issuer's freshness required (rh.fresh). Each row changes one field of
// the honest message, as the relay or the issuer can, and requires a
// refusal. rh.dlgroot and rh.notissuer are client/orglog's rows. `make
// spec-bindings`.

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var rootHeldVerifierBindings = map[string]func(t *testing.T){
	"rh.memberkey": func(t *testing.T) {
		g := newGrantOrg(t)
		// The same machine, person and groups, another key: the issuer's
		// copied key signs it, the log binds bob-1 to his own key.
		other, _ := g.o.person(t, "bob-1", "bob@acme.com", "ci")
		if _, err := g.o.ver.Check(other, g.o.iss, Peer{}, g.at); err == nil {
			t.Fatal("bob-1's name under a key the log does not bind admitted")
		}
	},
	"rh.apprmember": func(t *testing.T) {
		g := newGrantOrg(t)
		// ana's name on a machine key the log does not hold.
		ana2, k := g.o.person(t, "ana-2", "ana@acme.com", "ci")
		if err := g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, ana2, k)); err == nil {
			t.Error("an approval under an unlogged key admitted")
		}
		// ana's certificate, another key's signature.
		if err := g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, g.ana, newKey(t))); err == nil {
			t.Error("an approval not signed by its certificate's key admitted")
		}
	},
	"rh.apprpol": func(t *testing.T) {
		g := newGrantOrg(t)
		carol, k := g.o.person(t, "carol-1", "carol@acme.com", "ci")
		g.l.add(carol)
		_, err := g.o.ver.TakeLog(g.l.lines())
		check(t, err)
		if err := g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, carol, k)); err == nil {
			t.Error("an approval by a member the root named for nothing admitted")
		}
		// ana is pg's approver at db-1, not at db-2.
		self := Checked{Name: "db-2", Groups: []string{"db"}}
		gc := g.o.grantCert(t, g.bob, "person:bob@acme.com", "machine:db-2", "pg", g.until,
			approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-2", "pg", g.until, g.ana, g.anaKey))
		if _, _, err := g.o.ver.CheckGrant(gc, g.o.iss, g.bob, g.bobChecked, self, []string{"pg"}, g.at); err == nil {
			t.Error("an approval at a place the root named ana for nothing admitted")
		}
	},
	"rh.nogrant": func(t *testing.T) {
		g := newGrantOrg(t)
		for what, a := range map[string][]byte{"no approval": nil, "not an approval": []byte("{}"), "garbage": []byte("x")} {
			if err := g.admit(t, a); err == nil {
				t.Errorf("an issuer-signed grant with %s admitted", what)
			}
		}
	},
	"rh.grantwho": func(t *testing.T) {
		g := newGrantOrg(t)
		if err := g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:carol@acme.com", "machine:db-1", "pg", g.until, g.ana, g.anaKey)); err == nil {
			t.Error("an approval for another person admitted bob")
		}
	},
	"rh.grantsvc": func(t *testing.T) {
		g := newGrantOrg(t)
		g.l.approvers("web", "machine:db-1", "ana@acme.com")
		_, err := g.o.ver.TakeLog(g.l.lines())
		check(t, err)
		if err := g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "web", g.until, g.ana, g.anaKey)); err == nil {
			t.Error("an approval for another service admitted pg")
		}
	},
	"rh.apprall": func(t *testing.T) {
		g := newGrantOrg(t)
		var sa SignedAct
		check(t, json.Unmarshal(g.honest(t), &sa))
		var a GrantAct
		check(t, json.Unmarshal(sa.Body, &a))
		a.Until = a.Until.Add(time.Hour) // the relay widens the signed end
		body, err := json.Marshal(a)
		check(t, err)
		widened, err := json.Marshal(SignedAct{Body: body, Sig: sa.Sig, Cert: sa.Cert})
		check(t, err)
		if err := g.admit(t, widened); err == nil {
			t.Error("an approval whose body changed after signing admitted")
		}
		for what, a := range map[string]GrantAct{
			"another request":      {OrgID: g.o.orgID, Act: GrantApproveAct, ID: "r-other-999", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg", Until: g.until},
			"another organisation": {OrgID: "o-other", Act: GrantApproveAct, ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg", Until: g.until},
			"a denial":             {OrgID: g.o.orgID, Act: "deny", ID: "r-12345678", Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg", Until: g.until},
		} {
			if err := g.admit(t, signAct(t, a, g)); err == nil {
				t.Errorf("an approval of %s admitted", what)
			}
		}
	},
	"rh.fresh": func(t *testing.T) {
		g := newGrantOrg(t)
		v, err := NewVerifier(g.o.root, g.o.rec, Fingerprint(g.o.root), Fingerprint(g.o.rec))
		check(t, err)
		_, err = v.TakeLog(g.l.lines())
		check(t, err)
		if _, err := v.Check(g.bob, g.o.iss, Peer{}, g.at); err == nil {
			t.Fatal("a logged member admitted with no CRL of the issuer held")
		}
	},
}

func signAct(t testing.TB, a GrantAct, g *grantOrg) []byte {
	if a.Digest == "" {
		a.Digest = digestOf(testRequest(g.o.orgID, "", ""))
	}
	body, err := json.Marshal(a)
	check(t, err)
	sa, err := json.Marshal(SignedAct{Body: body, Sig: ed25519.Sign(g.anaKey, append([]byte(GrantActPrefix), body...)), Cert: g.ana.Raw})
	check(t, err)
	return sa
}

func TestRootHeldVerifierModelBindings(t *testing.T) {
	src, err := os.ReadFile("../../spec/proverif/rootheld.pv")
	check(t, err)
	var ids []string
	for _, m := range regexp.MustCompile(`BIND:(rh\.[a-z0-9.]+)`).FindAllSubmatch(src, -1) {
		if id := string(m[1]); id != "rh.dlgroot" && id != "rh.notissuer" && !strings.HasPrefix(id, "rh.cp") && !slices.Contains(ids, id) { // client/orglog's rows; the checkpoint's: checkpoint_bindings_test.go
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var rows []string
	for k := range rootHeldVerifierBindings {
		rows = append(rows, k)
	}
	slices.Sort(rows)
	if !slices.Equal(ids, rows) {
		t.Fatalf("rootheld.pv's verifier ids %v, rows %v", ids, rows)
	}
	for id, row := range rootHeldVerifierBindings {
		t.Run(id, row)
	}
}
