// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// crossOrg: the customer (a grant org: alice approves crm/web) and a
// vendor organisation whose engineer eng-mac (dan@vendor.example) asks.
type crossOrg struct {
	*grantOrg
	vendor  *grantOrg
	eng     member
	genesis []byte
}

func newCrossOrg(t *testing.T) *crossOrg {
	t.Helper()
	c := &crossOrg{grantOrg: newGrantOrg(t), vendor: newGrantOrg(t)}
	c.eng = c.vendor.member(t, "eng-mac", "dan@vendor.example", "web")
	c.genesis = c.vendor.vlog.log.Lines()[0]
	return c
}

// crossAct signs a with m's key (nil: the customer's root) for the customer.
func (c *crossOrg) crossAct(t *testing.T, m *member, a GrantAct, at time.Time) (GrantAnswer, error) {
	t.Helper()
	a.OrgID = c.iss.OrgID()
	key, cert := m.key, m.cert.Raw
	r, err := SignGrant(a, key, cert, at)
	if err != nil {
		t.Fatal(err)
	}
	return c.iss.ApplyGrant(r, at)
}

func (c *crossOrg) crossAsk(t *testing.T, id string, at time.Time) (GrantAnswer, error) {
	t.Helper()
	return c.crossAct(t, &c.eng, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: "web", ForS: 3600, Reason: "VENDOR-1", VOrg: c.vendor.vlog.org, Genesis: string(c.genesis)}, at)
}

func (c *crossOrg) request(t *testing.T, id string, at time.Time) StatusGrantRequest {
	t.Helper()
	for _, r := range c.status(t, at).Requests {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("request %s not in the status", id)
	return StatusGrantRequest{}
}

// approval is alice's cross-organisation approval of r signed at at.
func (c *crossOrg) approval(r StatusGrantRequest, at time.Time) GrantAct {
	return GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service,
		VOrg: r.VOrg, At: at, NB: at, Until: at.Add(30 * time.Minute), Rec: orgid.RecSessions}
}

func wantRefused(t *testing.T, err error, why string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), why) {
		t.Fatalf("got %v, want a refusal naming %q", err, why)
	}
}

// A vendor's engineer asks for crm/web with its organisation's genesis;
// the status shows the vendor's ids and entry; alice's cross approval
// signs a grant for the engineer's key carrying it, bounded by the
// approval's window; a reopened issuer still holds the request.
func TestCrossGrantAskApprove(t *testing.T) {
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	if asked, err := c.crossAsk(t, "xreq-0001", at); err != nil || asked.VID != c.vendor.iss.OrgID() || asked.Cert != nil {
		t.Fatalf("the ask's answer: %+v, %v (want the vendor's organisation id, where its answer goes)", asked, err)
	}
	r := c.request(t, "xreq-0001", at)
	if r.Who != "person:dan@vendor.example" || r.VOrg != c.vendor.vlog.org || r.VID != c.vendor.iss.OrgID() || string(r.Genesis) != string(c.genesis) {
		t.Fatalf("the status's cross request: %+v", r)
	}
	reopened, err := Open(c.lines, c.iss.key, c.sink)
	if err != nil {
		t.Fatal(err)
	}
	c.iss = reopened // the request survives the issuer's restart
	ans, err := c.crossAct(t, &c.alice, c.approval(r, at.Add(time.Minute)), at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if want := at.Add(31 * time.Minute); !ans.Until.Equal(want) {
		t.Errorf("until %s, want the approval's end %s", ans.Until, want)
	}
	st := c.status(t, at.Add(2*time.Minute))
	if len(st.Grants) != 1 || st.Grants[0].VOrg != c.vendor.vlog.org || st.Grants[0].VID != c.vendor.iss.OrgID() {
		t.Fatalf("the status's grants: %+v", st.Grants)
	}
	g := c.grantCert(t, ans.Serial, at.Add(2*time.Minute))
	if ans.VID != c.vendor.iss.OrgID() || !bytes.Equal(ans.Cert, g.Raw) { // what the issuer's service sends the vendor (orgenrol)
		t.Errorf("the approval's answer names vendor %q and carries a grant of %d bytes, want %s and the grant signed", ans.VID, len(ans.Cert), c.vendor.iss.OrgID())
	}
	gr, ok := orgid.GrantOf(g)
	var sa orgid.SignedAct
	var a GrantAct
	if !ok || json.Unmarshal([]byte(gr.Approval), &sa) != nil || json.Unmarshal(sa.Body, &a) != nil || a.VOrg != c.vendor.vlog.org || a.Rec != orgid.RecSessions {
		t.Fatalf("the grant's approval: %+v %+v", gr, a)
	}
	if string(g.RawSubjectPublicKeyInfo) != string(c.eng.cert.RawSubjectPublicKeyInfo) {
		t.Error("the grant is not for the engineer's key")
	}
}

// Each refusal names its reason.
func TestCrossGrantRefusals(t *testing.T) {
	at := t0.Add(time.Minute)
	t.Run("genesis-not-vorg", func(t *testing.T) {
		c := newCrossOrg(t)
		_, err := c.crossAct(t, &c.eng, GrantAct{Act: GrantAsk, ID: "xreq-0002", Where: "machine:crm", Service: "web", ForS: 3600, VOrg: c.vlog.org, Genesis: string(c.genesis)}, at)
		wantRefused(t, err, "not the genesis entry of organisation log")
	})
	t.Run("own-organisation", func(t *testing.T) {
		o := newLogOrg(t)
		v := newGrantOrg(t)
		eng := v.member(t, "eng-mac", "dan@vendor.example", "web")
		r, err := SignGrant(GrantAct{OrgID: o.iss.OrgID(), Act: GrantAsk, ID: "xreq-0003", Where: "machine:crm", Service: "web", ForS: 3600, VOrg: o.id, Genesis: string(o.kept[0])}, eng.key, eng.cert.Raw, at)
		if err != nil {
			t.Fatal(err)
		}
		_, err = o.iss.ApplyGrant(r, at)
		wantRefused(t, err, "names this organisation as its own vendor")
	})
	approve := func(t *testing.T, edit func(*GrantAct), why string) {
		t.Helper()
		c := newCrossOrg(t)
		if _, err := c.crossAsk(t, "xreq-0004", at); err != nil {
			t.Fatal(err)
		}
		a := c.approval(c.request(t, "xreq-0004", at), at.Add(time.Minute))
		edit(&a)
		_, err := c.crossAct(t, &c.alice, a, at.Add(time.Minute))
		wantRefused(t, err, why)
	}
	t.Run("member-approval", func(t *testing.T) {
		approve(t, func(a *GrantAct) { a.VOrg, a.At, a.NB, a.Rec = "", time.Time{}, time.Time{}, "" }, "its approval names that organisation")
	})
	t.Run("window-over-7d", func(t *testing.T) {
		approve(t, func(a *GrantAct) { a.Until = a.At.Add(orgid.MaxCrossGrantLife + time.Second) }, "more than 168h0m0s after its signing")
	})
	t.Run("not-recorded", func(t *testing.T) { approve(t, func(a *GrantAct) { a.Rec = "" }, "every session recorded") })
	t.Run("other-vendor", func(t *testing.T) { approve(t, func(a *GrantAct) { a.VOrg = "0000" }, "another vendor organisation") })
	t.Run("start-before-signing", func(t *testing.T) {
		approve(t, func(a *GrantAct) { a.NB = a.At.Add(-time.Second) }, "start is before its signing")
	})
	t.Run("cross-approval-of-member-request", func(t *testing.T) {
		c := newCrossOrg(t)
		r := c.ask(t, "req-00000009", time.Hour, at)
		a := c.approval(r, at.Add(time.Minute))
		a.VOrg = c.vendor.vlog.org
		_, err := c.crossAct(t, &c.alice, a, at.Add(time.Minute))
		wantRefused(t, err, "a cross-organisation approval of a member's request")
	})
	t.Run("rate-limit", func(t *testing.T) {
		// Each vendor organisation holds at most MaxCrossRequestsPerOrg
		// open requests, all of them together MaxCrossRequests: one
		// vendor cannot fill the queue against the others.
		c := newCrossOrg(t)
		another := func() {
			c.vendor = newGrantOrg(t)
			c.eng = c.vendor.member(t, "eng-mac", "dan@vendor.example", "web")
			c.genesis = c.vendor.vlog.log.Lines()[0]
		}
		n := 0
		for range MaxCrossRequests / MaxCrossRequestsPerOrg {
			for range MaxCrossRequestsPerOrg {
				if _, err := c.crossAsk(t, fmt.Sprintf("xreq-%04d", n), at); err != nil {
					t.Fatal(err)
				}
				n++
			}
			_, err := c.crossAsk(t, fmt.Sprintf("xreq-%04d", 100+n), at)
			wantRefused(t, err, "the most one organisation holds")
			another()
		}
		_, err := c.crossAsk(t, "xreq-0099", at)
		wantRefused(t, err, "requests of other organisations are open")
	})
}

// TestCrossGrantApproveGroup: the engineer may ask for the vendor's group
// (nfltr access request --group) and the approver approves exactly that
// Who: the grant, its approval and the request it carries name the group,
// which the serving machine checks against the vendor's log (orgid
// BIND:xg.who). An approver naming another person, or widening a person's
// request to the group (the deleted approve --group), is refused.
func TestCrossGrantApproveGroup(t *testing.T) {
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	if asked, err := c.crossAsk(t, "xreq-0001", at); err != nil || asked.VID != c.vendor.iss.OrgID() || asked.Cert != nil {
		t.Fatalf("the ask's answer: %+v, %v (want the vendor's organisation id, where its answer goes)", asked, err)
	}
	r := c.request(t, "xreq-0001", at)
	other := c.approval(r, at)
	other.Who = "person:eve@vendor.example"
	if _, err := c.crossAct(t, &c.alice, other, at); err == nil || !strings.Contains(err.Error(), "names another request") {
		t.Fatalf("an approval naming another person: %v", err)
	}
	widened := c.approval(r, at)
	widened.Who = "group:ci"
	if _, err := c.crossAct(t, &c.alice, widened, at); err == nil || !strings.Contains(err.Error(), "names another request") {
		t.Fatalf("an approval widening a person's request to the group: %v", err)
	}
	if _, err := c.crossAct(t, &c.eng, GrantAct{Act: GrantAsk, ID: "xreq-0002", Who: "group:ci", Where: "machine:crm", Service: "web", ForS: 3600,
		VOrg: c.vendor.vlog.org, Genesis: string(c.genesis)}, at); err != nil {
		t.Fatal(err)
	}
	r = c.request(t, "xreq-0002", at)
	a := c.approval(r, at)
	ans, err := c.crossAct(t, &c.alice, a, at)
	if err != nil {
		t.Fatal(err)
	}
	gr, _ := orgid.GrantOf(c.grantCert(t, ans.Serial, at))
	var sa orgid.SignedAct
	var got GrantAct
	var req GrantRequest
	var asked GrantAct
	if gr.Who != "group:ci" || json.Unmarshal([]byte(gr.Approval), &sa) != nil || json.Unmarshal(sa.Body, &got) != nil || got.Who != "group:ci" ||
		json.Unmarshal(sa.Req, &req) != nil || json.Unmarshal(req.Body, &asked) != nil || asked.Who != "group:ci" || !bytes.Equal(req.Cert, c.eng.cert.Raw) {
		t.Fatalf("the grant %+v, its approval %+v, its request %+v: want group:ci, the engineer's", gr, got, asked)
	}
}

// A request of another organisation whose id names an issued grant, or an
// id used before, is refused.
func TestCrossRequestIDNeverNamesAGrant(t *testing.T) {
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	if _, err := c.crossAsk(t, "req-x0000001", at); err != nil {
		t.Fatal(err)
	}
	g, err := c.crossAct(t, &c.alice, c.approval(c.request(t, "req-x0000001", at), at), at)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{g.Serial, "req-x0000001"} {
		_, err := c.crossAsk(t, id, at)
		wantRefused(t, err, "the request id is not a new one")
	}
}

// A denial of another organisation's request names that organisation in
// its answer, so the issuer's service tells it (orgenrol: before, the
// vendor was told nothing and its request stayed open in its eyes); a
// member's denied request names none.
func TestCrossDenialNamesTheVendor(t *testing.T) {
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	if _, err := c.crossAsk(t, "xreq-0001", at); err != nil {
		t.Fatal(err)
	}
	r := c.request(t, "xreq-0001", at)
	ans, err := c.crossAct(t, &c.alice, GrantAct{Act: GrantDeny, ID: r.ID, Digest: r.Digest}, at.Add(time.Minute))
	if err != nil || ans.Request != r.ID || ans.VID != c.vendor.iss.OrgID() || !ans.Denied || ans.Cert != nil {
		t.Fatalf("the denial's answer: %+v, %v; want the vendor's organisation, denied, no grant", ans, err)
	}
	o := newGrantOrg(t)
	d := o.ask(t, "req-00000009", time.Hour, at)
	if ans, err := o.act(t, &o.alice, GrantAct{Act: GrantDeny, ID: d.ID, Digest: d.Digest}, at); err != nil || ans.VID != "" || !ans.Denied {
		t.Fatalf("a member's denied request: %+v, %v", ans, err)
	}
}

// Clock skew widens no replay (Fable, r113a): another organisation's
// request signed ClockSkew ahead is open OrderLife from the issuer's
// receipt, and the same signed request sent again is refused while its act
// is not void (OrderLife plus ClockSkew from the receipt), the request
// expired or not. Its certificate is the vendor's to bound: here one
// outliving both.
func TestCrossAskSkewWidensNoReplay(t *testing.T) {
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	tmpl := *c.eng.cert
	tmpl.NotAfter = t0.Add(3 * OrderLife)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, c.vendor.iss.Cert(), c.eng.key.Public(), c.vendor.iss.key)
	if err != nil {
		t.Fatal(err)
	}
	r, err := SignGrant(GrantAct{OrgID: c.iss.OrgID(), Act: GrantAsk, ID: "req-00000040", Where: "machine:crm", Service: "web", ForS: 3600, VOrg: c.vendor.vlog.org, Genesis: string(c.genesis)}, c.eng.key, der, at.Add(ClockSkew))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.iss.ApplyGrant(r, at); err != nil {
		t.Fatalf("signed ClockSkew ahead: %v", err)
	}
	for _, q := range c.status(t, at.Add(OrderLife)).Requests {
		if q.ID == "req-00000040" {
			t.Error("a request signed ClockSkew ahead is open OrderLife after its receipt: its expiry is the act's claimed time")
		}
	}
	_, err = c.iss.ApplyGrant(r, at.Add(OrderLife+ClockSkew-time.Second))
	wantRefused(t, err, "the request id is not a new one")
}
