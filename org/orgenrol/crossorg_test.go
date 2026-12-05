// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
	"github.com/nfltr/relay/org/internal/orgfiles"
	"github.com/nfltr/relay/org/orgissuer"
	"github.com/nfltr/relay/org/orgpki"
)

// vendorOrg is another organisation's engineer: its member log's genesis
// and the engineer's key and certificate (a customer's issuer checks only
// that the request is signed by the certificate's key: orgpki crossAsk).
type vendorOrg struct {
	id, vorg string
	genesis  []byte
	key      ed25519.PrivateKey
	cert     *x509.Certificate
}

func newVendorOrg(t *testing.T, now time.Time) vendorOrg {
	t.Helper()
	o := newOrg(t, now)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	g, err := orgpki.MemberLogGenesis(o.rootKey, o.id, "vendor", [2]crypto.PublicKey{o.recKey.Public(), other.Public()}, now)
	check(t, err)
	e, err := orglog.Parse(g)
	check(t, err)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "eng-1"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}, &x509.Certificate{Subject: pkix.Name{CommonName: "vendor issuer"}}, pub, key)
	check(t, err)
	cert, err := x509.ParseCertificate(der)
	check(t, err)
	return vendorOrg{id: o.id, vorg: e.ID(), genesis: g, key: key, cert: cert}
}

func (v vendorOrg) ask(t *testing.T, f *fleet, id, service string) orgpki.GrantRequest {
	t.Helper()
	r, err := orgpki.SignGrant(orgpki.GrantAct{OrgID: f.org.id, Act: orgpki.GrantAsk, ID: id, Where: "machine:web-1", Service: service, ForS: 3600, Reason: "VENDOR-1",
		VOrg: v.vorg, Genesis: string(v.genesis)}, v.key, v.cert.Raw, f.clk.Now())
	check(t, err)
	return r
}

// answersIn are the answers the relay holds in box.
func answersIn(t *testing.T, f *fleet, box string) []orgpki.Answer {
	t.Helper()
	envs, _, err := f.relay.Pull(f.ctx, box, 0, 0, 0)
	check(t, err)
	var out []orgpki.Answer
	for _, e := range envs {
		var a orgpki.Answer
		check(t, json.Unmarshal(e.Payload, &a))
		out = append(out, a)
	}
	return out
}

// Another organisation's request is answered in that organisation's own
// answers mailbox, a refusal too, and never in the members' shared one:
// opened to other accounts, the shared broadcast would show every vendor
// every answer.
func TestCrossRequestIsAnsweredInTheVendorsOwnMailbox(t *testing.T) {
	f := newFleet(t)
	v, w := newVendorOrg(t, f.clk.Now()), newVendorOrg(t, f.clk.Now())
	shared := len(answersIn(t, f, orgpki.AnswersMailbox(f.org.id)))
	a, err := SendCrossGrant(f.ctx, f.relay, f.org.id, v.id, v.ask(t, f, "xreq-0001", "pg"), hang)
	if err != nil || a.Request != "xreq-0001" {
		t.Fatalf("the vendor's request: %+v, %v", a, err)
	}
	if _, err := SendCrossGrant(f.ctx, f.relay, f.org.id, v.id, v.ask(t, f, "xreq-0002", "a b"), hang); !errors.Is(err, ErrIssuerRefused) {
		t.Fatalf("a request for no service: %v, want the issuer's refusal read in the vendor's mailbox", err)
	}
	if got := answersIn(t, f, orgpki.VendorAnswersMailbox(f.org.id, v.id)); len(got) != 2 {
		t.Fatalf("the vendor's mailbox holds %d answers, want its 2", len(got))
	}
	if got := len(answersIn(t, f, orgpki.AnswersMailbox(f.org.id))); got != shared {
		t.Errorf("the members' answers grew by %d: a vendor's answer is in the shared broadcast", got-shared)
	}
	if got := answersIn(t, f, orgpki.VendorAnswersMailbox(f.org.id, w.id)); len(got) != 0 {
		t.Errorf("another vendor's mailbox holds %d of this vendor's answers", len(got))
	}
	// A vendor that reads the members' answers (SendGrant, as before)
	// finds none.
	if _, err := SendGrant(f.ctx, f.relay, f.org.id, v.ask(t, f, "xreq-0003", "pg"), 300*time.Millisecond); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("the vendor's answer read in the members' broadcast: %v", err)
	}
}

// A request the relay stamped with the organisation its sender's account
// bound is taken only as that organisation's request for access, and is
// answered in that organisation's mailbox: a vendor does not ask as
// another organisation, and another account sends the drop box nothing
// else.
func TestStampedRequestIsItsAccountsOrganisations(t *testing.T) {
	f := newFleet(t)
	v, w := newVendorOrg(t, f.clk.Now()), newVendorOrg(t, f.clk.Now())
	s := &service{Service: Service{Mailbox: f.relay, Dir: f.org.dir}, org: f.org.id}
	post := func(id string, req orgpki.Request, sender string) orgpki.Answer {
		t.Helper()
		req.ID = id
		payload, err := json.Marshal(req)
		check(t, err)
		_, err = s.answer(f.ctx, mailboxclient.Envelope{Payload: payload, Sender: sender}, f.clk.Now())
		check(t, err)
		for _, a := range answersIn(t, f, orgpki.VendorAnswersMailbox(f.org.id, strings.TrimPrefix(sender, orgpki.OrgSenderPrefix))) {
			if a.ID == id {
				return a
			}
		}
		t.Fatalf("no answer to %s in the mailbox of %s", id, sender)
		return orgpki.Answer{}
	}
	ask := v.ask(t, f, "xreq-0001", "pg")
	if a := post("s-1", orgpki.Request{Grant: &ask}, orgpki.OrgSenderPrefix+v.id); a.Refused != "" || a.Grant == nil {
		t.Fatalf("the vendor's own stamped request: %+v", a)
	}
	ask = v.ask(t, f, "xreq-0002", "pg")
	if a := post("s-2", orgpki.Request{Grant: &ask}, orgpki.OrgSenderPrefix+w.id); !strings.Contains(a.Refused, "the relay received it from the account of organisation "+w.id) {
		t.Errorf("a request naming %s from the account of %s: %+v", v.id, w.id, a)
	}
	if a := post("s-3", orgpki.Request{Audit: &orgpki.AuditRequest{}}, orgpki.OrgSenderPrefix+w.id); !strings.Contains(a.Refused, "only a request for access") {
		t.Errorf("another account's audit request: %+v", a)
	}
}

// An approval of another organisation's request puts the grant and the
// issuer's certificate in that organisation's answers, kept until the
// grant ends: the vendor's machine takes them from there (CrossGrants,
// orgid TakeCrossOrg) under the customer's root and CRL (TrustOrg), with
// no read of the customer's status or member log.
func TestCrossGrantReachesTheVendorByItsAnswers(t *testing.T) {
	f := newFleet(t)
	v := newVendorOrg(t, f.clk.Now())
	now := f.clk.Now()
	var iss *x509.Certificate
	var issKey crypto.Signer
	f.org.do(t, func(i *orgpki.Issuer, _ *orgissuer.Store) { iss = i.Cert() })
	kdata, err := os.ReadFile(filepath.Join(f.org.dir, orgissuer.IssuerKeyFile))
	check(t, err)
	issKey, err = orgissuer.ReadKey(kdata, orgissuer.PEMIssuer)
	check(t, err)
	until := now.Add(30 * time.Minute)
	gder, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(99), NotBefore: now, NotAfter: until, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, iss, v.cert.PublicKey, issKey)
	check(t, err)
	// The issuer's decision of an approver's approval, as its spool keeps
	// it (service.answer posts a spooled decision as it was decided).
	approve := orgpki.Request{ID: "approve-1", Grant: &orgpki.GrantRequest{Body: []byte(`{"act":"approve"}`)}}
	decided, err := json.Marshal(orgpki.Answer{ID: approve.ID, Issuer: iss.Raw, Grant: &orgpki.GrantAnswer{Request: "xreq-0001", Serial: "63", Until: until, VID: v.id, Cert: gder}})
	check(t, err)
	sum := sha256.Sum256([]byte(approve.ID))
	check(t, orgfiles.Write(filepath.Join(f.org.dir, spoolDir, hex.EncodeToString(sum[:])), decided, 0o600))
	payload, err := json.Marshal(approve)
	check(t, err)
	s := &service{Service: Service{Mailbox: f.relay, Dir: f.org.dir}, org: f.org.id}
	_, err = s.answer(f.ctx, mailboxclient.Envelope{Payload: payload}, now)
	check(t, err)
	// The approver reads its answer among the members'; the vendor's
	// mailbox holds the grant.
	if a, err := answerOf(f.ctx, f.relay, f.org.id, []string{approve.ID}, hang); err != nil || a.Grant == nil || a.Grant.Serial != "63" {
		t.Fatalf("the approver's answer: %+v, %v", a, err)
	}
	gotIss, grants, err := CrossGrants(f.ctx, f.relay, f.org.id, v.id)
	if err != nil || len(grants) != 1 || gotIss == nil || !gotIss.Equal(iss) || !grants[0].Equal(mustCert(t, gder)) {
		t.Fatalf("the vendor's grants: %d, issuer %v, %v", len(grants), gotIss != nil, err)
	}
	if _, grants, err := CrossGrants(f.ctx, f.relay, f.org.id, "o-another"); err != nil || len(grants) != 0 {
		t.Errorf("another organisation reads %d grants (%v)", len(grants), err)
	}
	// The verifier of the customer: from its root and CRL. The member log
	// and the status are refused to the vendor here, as the relay refuses
	// them to another account.
	denied := &refuses{Mailbox: f.relay, boxes: []string{orgpki.MemberLogMailbox(f.org.id), orgpki.AnswersMailbox(f.org.id)}}
	ver, err := TrustOrg(f.ctx, denied, f.org.id, hang, f.clk.Now)
	if err != nil {
		t.Fatalf("the customer's verifier from its root and CRL alone: %v", err)
	}
	if _, err := ver.Check(f.joined.Cert, iss, orgid.Peer{Name: "web-1"}, f.clk.Now()); err != nil {
		t.Errorf("the customer's web-1 under its root and CRL: %v", err)
	}
	if _, err := TrustOrg(f.ctx, f.relay, v.id, 200*time.Millisecond, f.clk.Now); err == nil {
		t.Error("an organisation the relay holds no root of was trusted")
	}
}

func mustCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	check(t, err)
	return c
}

// refuses is a relay that refuses every read of boxes.
type refuses struct {
	Mailbox
	boxes []string
}

func (r *refuses) Pull(ctx context.Context, box string, after uint64, max int, wait time.Duration) ([]mailboxclient.Envelope, string, error) {
	for _, b := range r.boxes {
		if b == box {
			return nil, "", os.ErrPermission
		}
	}
	return r.Mailbox.Pull(ctx, box, after, max, wait)
}

// A denial of another organisation's request reaches that organisation in
// its own answers (CrossDenied), and no other's: before, the issuer told
// the vendor nothing, and its request stayed open in its eyes until it
// expired.
func TestCrossDenialReachesTheVendor(t *testing.T) {
	f := newFleet(t)
	v := newVendorOrg(t, f.clk.Now())
	deny := orgpki.Request{ID: "deny-1", Grant: &orgpki.GrantRequest{Body: []byte(`{"act":"deny"}`)}}
	decided, err := json.Marshal(orgpki.Answer{ID: deny.ID, Grant: &orgpki.GrantAnswer{Request: "xreq-0002", VID: v.id, Denied: true}})
	check(t, err)
	sum := sha256.Sum256([]byte(deny.ID))
	check(t, orgfiles.Write(filepath.Join(f.org.dir, spoolDir, hex.EncodeToString(sum[:])), decided, 0o600))
	payload, err := json.Marshal(deny)
	check(t, err)
	s := &service{Service: Service{Mailbox: f.relay, Dir: f.org.dir}, org: f.org.id}
	_, err = s.answer(f.ctx, mailboxclient.Envelope{Payload: payload}, f.clk.Now())
	check(t, err)
	if got, err := CrossDenied(f.ctx, f.relay, f.org.id, v.id); err != nil || len(got) != 1 || got[0] != "xreq-0002" {
		t.Fatalf("the vendor's denied requests: %v, %v; want xreq-0002", got, err)
	}
	if got, err := CrossDenied(f.ctx, f.relay, f.org.id, "o-another"); err != nil || len(got) != 0 {
		t.Errorf("another organisation reads denials %v (%v)", got, err)
	}
	if _, grants, err := CrossGrants(f.ctx, f.relay, f.org.id, v.id); err != nil || len(grants) != 0 {
		t.Errorf("a denial is read as %d grants (%v)", len(grants), err)
	}
}

// acks counts a relay's acknowledgements.
type acks struct {
	*relay
	n int
}

func (a *acks) Ack(ctx context.Context, box string, through uint64) error {
	a.n++
	return a.relay.Ack(ctx, box, through)
}

// An approver reads the vendors' requests in the request drop box while
// no issuer takes them (the issuer off): each stamped, signed ask of
// another organisation, as the issuer would list it, with the relay's
// stamp beside it, and nothing else; the box is read whole and never
// acknowledged, so the issuer still takes every request later (the relay
// model Reach.tla ApproverRead: read only).
func TestCrossRequestsReadsTheBoxWithoutTakingIt(t *testing.T) {
	clk := &clock{t: time.Now().Truncate(time.Second)}
	f := &fleet{relay: newRelay(), org: newOrg(t, clk.Now()), clk: clk, ctx: t.Context()}
	v, w := newVendorOrg(t, clk.Now()), newVendorOrg(t, clk.Now())
	box := orgpki.EnrolMailbox(f.org.id)
	post := func(from string, req orgpki.Request) {
		t.Helper()
		payload, err := json.Marshal(req)
		check(t, err)
		f.relay.from = from
		_, err = f.relay.Append(f.ctx, box, payload, mailboxclient.AppendOptions{})
		check(t, err)
	}
	ask := v.ask(t, f, "xreq-0001", "pg")
	post(orgpki.OrgSenderPrefix+v.id, orgpki.Request{ID: "s-1", Grant: &ask})
	other := v.ask(t, f, "xreq-0002", "pg") // v's request, w's account: listed with w's stamp, which the approver refuses
	post(orgpki.OrgSenderPrefix+w.id, orgpki.Request{ID: "s-2", Grant: &other})
	forged := v.ask(t, f, "xreq-0003", "pg")
	forged.Sig[0] ^= 1
	post(orgpki.OrgSenderPrefix+v.id, orgpki.Request{ID: "s-3", Grant: &forged})
	mine := v.ask(t, f, "xreq-0004", "pg") // no stamp: a machine of this account
	post("web-1", orgpki.Request{ID: "s-4", Grant: &mine})
	post(orgpki.OrgSenderPrefix+v.id, orgpki.Request{ID: "s-5", Audit: &orgpki.AuditRequest{}})
	for i := range 3 {
		a := w.ask(t, f, fmt.Sprintf("xreq-01%02d", i), "pg")
		post(orgpki.OrgSenderPrefix+w.id, orgpki.Request{ID: fmt.Sprint("t-", i), Grant: &a})
	}

	mb := &acks{relay: f.relay}
	got, err := CrossRequests(f.ctx, mb, f.org.id)
	check(t, err)
	var ids []string
	for _, c := range got {
		ids = append(ids, c.Request.ID+" "+c.Stamp+" "+c.Request.VID)
	}
	want := []string{"xreq-0001 " + v.id + " " + v.id, "xreq-0002 " + w.id + " " + v.id,
		"xreq-0100 " + w.id + " " + w.id, "xreq-0101 " + w.id + " " + w.id, "xreq-0102 " + w.id + " " + w.id}
	if !slices.Equal(ids, want) {
		t.Fatalf("read %q, want %q", ids, want)
	}
	if r := got[0].Request; r.Where != "machine:web-1" || r.Service != "pg" || r.ForS != 3600 || r.Req == "" || r.Digest == "" || r.Genesis != string(v.genesis) {
		t.Errorf("the request as read: %+v", r)
	}
	if mb.n != 0 {
		t.Errorf("the read acknowledged %d times: it drains the issuer's box", mb.n)
	}
	if n := len(f.relay.boxes[box]); n != 8 {
		t.Errorf("the box holds %d requests after the read, want all 8", n)
	}
}
