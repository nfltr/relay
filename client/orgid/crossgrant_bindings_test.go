// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The bindings of spec/proverif/crossgrant.pv (lane VENDORFLOW2): each row
// changes what a relay, either issuer or an organisation of the
// attacker's own can change in an honest admission and requires a
// refusal; the honest admission passes. `make spec-bindings`.

import (
	"crypto/x509"
	"encoding/json"
	"maps"
	"os"
	"regexp"
	"slices"
	"testing"
	"time"
)

// TestCrossGrantModelBindings: every xg.* id of crossgrant.pv has its row
// here, and each passes.
func TestCrossGrantModelBindings(t *testing.T) {
	src, err := os.ReadFile("../../spec/proverif/crossgrant.pv")
	check(t, err)
	var ids []string
	for _, m := range regexp.MustCompile(`BIND:(xg\.[a-z]+)`).FindAllSubmatch(src, -1) {
		if id := string(m[1]); !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	if rows := slices.Sorted(maps.Keys(xgBindings)); !slices.Equal(ids, rows) {
		t.Fatalf("crossgrant.pv's ids %v, rows %v", ids, rows)
	}
	for id, row := range xgBindings {
		t.Run(id, row)
	}
}

// refusedXG fails unless err is a refusal; honest must pass first.
func refusedXG(t *testing.T, x *xgOrg, what string, err error) {
	t.Helper()
	if herr := x.admit(t, signed(t, x.act(nil), x.ana, x.anaKey)); herr != nil {
		t.Fatalf("the honest admission: %v", herr)
	}
	if err == nil {
		t.Fatalf("%s: admitted", what)
	}
}

var xgBindings = map[string]func(*testing.T){
	// The vendor's member entry only under the root the grant's vorg pins:
	// an organisation of the attacker's own whose log binds its key to the
	// same person and group is refused on the vendor's grant; a verifier
	// filed under vorg whose log is another genesis pins nothing.
	"xg.vorg": func(t *testing.T) {
		x := newXGOrg(t)
		rogue := newTestOrg(t, t0)
		rl := rogue.memberLog(t)
		mal, _ := rogue.person(t, "eng-1", "eng@vendor.example", "ci")
		rl.add(mal)
		x.vendor(t, rogue, rl.log.Org())
		_, _, err := x.admitAs(t, mal, rogue.iss, signed(t, x.act(nil), x.ana, x.anaKey), x.at)
		refusedXG(t, x, "another organisation's key, same person", err)
		y := newXGOrg(t)
		y.vendor(t, rogue, y.vorg+"x") // filed under a vorg its log is not
		_, _, err = y.admitAs(t, mal, rogue.iss, y.matching(t, func(a *GrantAct) { a.VOrg = y.vorg + "x" }, y.ana, y.anaKey, mal), y.at)
		refusedXG(t, y, "a vendor verifier its log does not pin", err)
	},
	// ... for exactly the session's key: a leaf the vendor's issuer signs
	// for a key its log does not hold, same name and person, is refused.
	"xg.vmember": func(t *testing.T) {
		x := newXGOrg(t)
		forged, _ := x.v.person(t, "eng-1", "eng@vendor.example", "ci")
		_, _, err := x.admitAs(t, forged, x.v.iss, signed(t, x.act(nil), x.ana, x.anaKey), x.at)
		refusedXG(t, x, "a key the vendor's log does not hold", err)
	},
	// The grant names that entry's person or group.
	"xg.who": func(t *testing.T) {
		x := newXGOrg(t)
		for _, who := range []string{"person:other@vendor.example", "group:db", "machine:eng-1"} {
			refusedXG(t, x, who, x.admit(t, x.matching(t, func(a *GrantAct) { a.Who = who }, x.ana, x.anaKey, x.eng)))
		}
	},
	// The grant's service is the one opened, at this machine.
	"xg.svc": func(t *testing.T) {
		x := newXGOrg(t)
		// the root's: it may sign for any service, so only this check stands
		refusedXG(t, x, "another service", x.admit(t, x.matching(t, func(a *GrantAct) { a.Service = "ssh" }, nil, x.c.rootKey, x.eng)))
		refusedXG(t, x, "another machine", x.admit(t, x.matching(t, func(a *GrantAct) { a.Where = "machine:db-2" }, nil, x.c.rootKey, x.eng)))
	},
	// nb and until are the grant's, signed, judged by this machine's clock;
	// at most MaxCrossGrantLife after its signing.
	"xg.window": func(t *testing.T) {
		x := newXGOrg(t)
		for what, edit := range map[string]func(*GrantAct){
			"not started":     func(a *GrantAct) { a.NB = x.at.Add(time.Second) },
			"ended":           func(a *GrantAct) { a.Until = x.at },
			"longer than 7 d": func(a *GrantAct) { a.At = t0.Add(-MaxCrossGrantLife) },
			"start before at": func(a *GrantAct) { a.NB = t0.Add(-time.Second) },
			"no signing time": func(a *GrantAct) { a.At = time.Time{} },
		} {
			refusedXG(t, x, what, x.admit(t, signed(t, x.act(edit), x.ana, x.anaKey)))
		}
		sa := signed(t, x.act(nil), x.ana, x.anaKey)
		_, _, err := x.admitAs(t, x.eng, x.v.iss, sa, x.until)
		refusedXG(t, x, "at its end", err)
		body := x.act(func(a *GrantAct) { a.Until = x.until.Add(time.Hour) })
		forged := signed(t, x.act(nil), x.ana, x.anaKey) // the signature over the shorter end, the body widened
		refusedXG(t, x, "a widened end", x.admit(t, swapBody(t, forged, body)))
	},
	// The record flag is the grant's, signed.
	"xg.rec": func(t *testing.T) {
		x := newXGOrg(t)
		refusedXG(t, x, "no record", x.admit(t, signed(t, x.act(func(a *GrantAct) { a.Rec = "" }), x.ana, x.anaKey)))
		refusedXG(t, x, "record dropped after signing", x.admit(t, swapBody(t, signed(t, x.act(nil), x.ana, x.anaKey), x.act(func(a *GrantAct) { a.Rec = "" }))))
	},
	// The customer's root, or an approver's machine the customer's log
	// binds and its root named for the service.
	"xg.signer": func(t *testing.T) {
		x := newXGOrg(t)
		refusedXG(t, x, "carol, named for nothing", x.admit(t, signed(t, x.act(nil), x.carol, x.carolKey)))
		refusedXG(t, x, "ana for another service", x.admit(t, signed(t, x.act(func(a *GrantAct) { a.Service = "ssh" }), x.ana, x.anaKey)))
		refusedXG(t, x, "the vendor's root", x.admit(t, signed(t, x.act(nil), nil, x.v.rootKey)))
		refusedXG(t, x, "the vendor's engineer", x.admit(t, signed(t, x.act(nil), x.eng, nil)))
	},
	// Neither issuer's key signs a grant or member entry the agent takes.
	"xg.notissuer": func(t *testing.T) {
		x := newXGOrg(t)
		refusedXG(t, x, "the customer's issuer", x.admit(t, signed(t, x.act(nil), x.c.iss, x.c.issKey)))
		refusedXG(t, x, "the vendor's issuer", x.admit(t, signed(t, x.act(nil), x.v.iss, x.v.issKey)))
		refusedXG(t, x, "the customer's issuer as root", x.admit(t, signed(t, x.act(nil), nil, x.c.issKey)))
	},
}

// matching is x.act(edit) signed by key (cert nil: the root), carried
// with a request leaf's key signed for exactly what the edited approval
// names: the request binding passes, so only the row's own check
// refuses it.
func (x *xgOrg) matching(t *testing.T, edit func(*GrantAct), cert *x509.Certificate, key any, leaf *x509.Certificate) []byte {
	t.Helper()
	var a GrantAct
	check(t, json.Unmarshal(x.act(edit), &a))
	who := a.Who
	if who == "person:eng@vendor.example" {
		who = "" // the engineer's own
	}
	req := mustJSON(t, GrantAct{OrgID: a.OrgID, Act: GrantRequestAct, ID: a.ID, Who: who, Where: a.Where, Service: a.Service,
		ForS: int64(MaxGrantFor / time.Second), VOrg: a.VOrg, NotAfter: t0.Add(24 * time.Hour)})
	a.Digest = digestOf(req)
	return withRequest(t, signed(t, mustJSON(t, a), cert, key), req, leaf)
}

// swapBody is sa with its body replaced, its signature kept.
func swapBody(t *testing.T, sa, body []byte) []byte {
	t.Helper()
	var s SignedAct
	check(t, json.Unmarshal(sa, &s))
	s.Body = body
	b, err := json.Marshal(s)
	check(t, err)
	return b
}
