// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// Cross-organisation requests at the issuer: a machine
// of another organisation (a vendor's engineer) asks for one service of
// this organisation. The issuer cannot check the requester (its key is in
// the vendor's log, which only a serving machine holds): it takes the
// request on the signature of the certificate it carries, a wish only,
// at most MaxCrossRequests open at once. An approver signs a
// cross-organisation approval (client/orgid GrantAct VOrg, At, NB, Rec)
// over it, and the serving machine checks the vendor's log, the approval
// and the window itself (client/orgid CheckCrossGrant).

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// MaxCrossRequests bounds the open requests of other organisations'
// machines: anyone on the relay can send one, none is checked here.
const MaxCrossRequests = 16

// MaxCrossRequestsPerOrg bounds the open requests of one other
// organisation, so that one vendor cannot fill MaxCrossRequests against
// the others (the relay model Reach.tla RequestsBoundedPerOrg; the
// relay bounds the requests the issuer has not yet read, the issuer those
// no approver has answered).
const MaxCrossRequestsPerOrg = 2

// crossAskSigner is the requester of a cross-organisation ask: its
// certificate's name and person, unexpired, its key the signer.
func crossAskSigner(r GrantRequest, now time.Time) (name, person string, cert *x509.Certificate, why string) {
	c, err := x509.ParseCertificate(r.Cert)
	if err != nil {
		return "", "", nil, "the signer's certificate: " + err.Error()
	}
	switch {
	case now.Before(c.NotBefore) || !now.Before(c.NotAfter):
		return "", "", nil, "the signer's certificate is not valid now"
	case !verifyRenewSig(c.PublicKey, append([]byte(grantPrefix), r.Body...), r.Sig):
		return "", "", nil, "not signed by the certificate's key"
	}
	return c.Subject.CommonName, orgid.PersonOf(c), c, ""
}

// crossAsk logs a request of another organisation's machine (Grant.tla
// Request, CrossGrant.tla's request). Callers hold mu.
func (i *Issuer) crossAsk(a GrantAct, r GrantRequest, name, person string, _ *x509.Certificate, now time.Time) (GrantAnswer, error) {
	g, verr := crossEntry(a, r, name, person)
	vid, who := g.VID, g.Who
	e := Entry{Time: now, Act: ActGrantAsk, Name: name, Actor: person, Cert: r.Cert, NotAfter: now.Add(OrderLife), Grant: g}
	open, own := 0, 0
	for _, q := range i.grants.reqs {
		if q.VOrg != "" && q.answered == "" && now.Before(q.void) {
			open++
			if q.VID == vid {
				own++
			}
		}
	}
	for_ := time.Duration(a.ForS) * time.Second
	switch {
	case verr != nil:
		return GrantAnswer{}, i.refuse(e, "the request's organisation: "+verr.Error())
	case i.held() && i.mlog.log.Org() == a.VOrg:
		return GrantAnswer{}, i.refuse(e, "the request names this organisation as its own vendor: a member asks without --org")
	case own >= MaxCrossRequestsPerOrg:
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("organisation %s has %d requests open here, the most one organisation holds: wait for an approver's answer, or for one to expire", vid, MaxCrossRequestsPerOrg))
	case open >= MaxCrossRequests:
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("%d requests of other organisations are open, the most the issuer holds: answer or let them expire", MaxCrossRequests))
	case !grantIDRE().MatchString(a.ID) || i.grants.reqs[a.ID] != nil || i.grants.issued[a.ID] != nil: // a revoke by id names one thing
		return GrantAnswer{}, i.refuse(e, "the request id is not a new one")
	case !validPlace(a.Where) || a.Service == "" || a.Service == orgid.AnyService || strings.ContainsAny(a.Service, " /:\x00"):
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("%s/%s is not one service of a machine or a group", a.Where, a.Service))
	case for_ <= 0 || for_ > MaxGrantFor || for_ > orgid.MaxCrossGrantLife:
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("a grant is for more than 0 and at most %s", min(MaxGrantFor, orgid.MaxCrossGrantLife)))
	case len(a.Reason) > 200:
		return GrantAnswer{}, i.refuse(e, "the reason is longer than 200 bytes")
	}
	if err := i.commit(e); err != nil {
		return GrantAnswer{}, err
	}
	grantLine(map[string]any{"ev": "req", "o": i.orgID, "id": a.ID, "who": who, "where": a.Where, "svc": a.Service, "d": a.ForS, "t": now.Unix(), "vorg": a.VOrg})
	return GrantAnswer{Request: a.ID, VID: vid}, nil
}

// crossEntry is the log entry's grant of a cross-organisation ask a by
// its signer name, person: the vendor's organisation id its genesis entry
// names (the error: it names none).
func crossEntry(a GrantAct, r GrantRequest, name, person string) (*GrantEntry, error) {
	// The person the vendor's log binds the key to, as the engineer's
	// machine states it (its certificate need not name one): unchecked
	// here, shown to the approver, and checked by the serving machine
	// against the vendor's log (crossgrant.pv BIND:xg.who).
	// A Who of the vendor's group is the engineer's own ask (nfltr access
	// request --group); the serving machine checks its key is in it.
	who := orgid.PrincipalOf(orgid.Checked{Name: name, Person: person})
	if p, ok := strings.CutPrefix(a.Who, orgid.KindPerson+":"); ok && p != "" && !strings.ContainsAny(p, " /\x00") || vendorGroup(a.Who) {
		who = a.Who
	}
	sum := sha256.Sum256(r.Body)
	vid, err := orgid.VendorOrgID([]byte(a.Genesis), a.VOrg)
	return &GrantEntry{ID: a.ID, Who: who, Where: a.Where, Service: a.Service, ForS: a.ForS, Reason: a.Reason, Digest: hex.EncodeToString(sum[:]),
		VOrg: a.VOrg, VID: vid, Genesis: a.Genesis, Req: requestJSON(r)}, err
}

// CrossAskOf is the open request of organisation orgID that r, a signed
// ask of another organisation's machine, is, as the issuer would list it
// (the issuer's own check of an ask): read where no issuer took it yet (orgenrol CrossRequests,
// the issuer off). The signer's certificate and signature, the act's
// organisation and end, and the vendor's organisation id are checked as
// the issuer checks them; the rest is the approver's and the serving
// machine's (client/orgid CheckCrossGrant). At is when it was signed,
// Void the act's own end.
func CrossAskOf(orgID string, r GrantRequest, now time.Time) (StatusGrantRequest, error) {
	var a GrantAct
	if json.Unmarshal(r.Body, &a) != nil || a.Act != GrantAsk || a.VOrg == "" || r.Cert == nil {
		return StatusGrantRequest{}, errors.New("not a request of another organisation's machine")
	}
	name, person, _, why := crossAskSigner(r, now)
	switch {
	case why != "":
		return StatusGrantRequest{}, errors.New(why)
	case a.OrgID != orgID:
		return StatusGrantRequest{}, fmt.Errorf("the act is of organisation %q, not %s", a.OrgID, orgID)
	case !now.Before(a.NotAfter) || a.NotAfter.Sub(now) > OrderLife:
		return StatusGrantRequest{}, errors.New("the act is void (until " + a.NotAfter.UTC().Format(time.RFC3339) + ")")
	}
	g, err := crossEntry(a, r, name, person)
	if err != nil {
		return StatusGrantRequest{}, fmt.Errorf("the request's organisation: %w", err)
	}
	return StatusGrantRequest{ID: g.ID, Who: g.Who, Where: g.Where, Service: g.Service, ForS: g.ForS, Reason: g.Reason, At: a.NotAfter.Add(-OrderLife), Void: a.NotAfter,
		Digest: g.Digest, VOrg: g.VOrg, VID: g.VID, Genesis: g.Genesis, Req: g.Req}, nil
}

// crossApprovalWhy is why an approval a of req is refused for its kind:
// a cross-organisation request takes only a cross-organisation approval
// of its vendor, recorded, signed before its start and ending within
// orgid.MaxCrossGrantLife of its signing; a member's request takes none.
func crossApprovalWhy(a GrantAct, req *grantReq) string {
	switch {
	case req.VOrg == "" && a.VOrg != "":
		return "a cross-organisation approval of a member's request"
	case req.VOrg == "":
		return ""
	case a.VOrg == "":
		return "request " + req.ID + " is of organisation " + req.VID + ": its approval names that organisation (a cross-organisation approval)"
	case a.VOrg != req.VOrg:
		return "the approval names another vendor organisation than the request"
	case a.Rec != orgid.RecSessions:
		return "the approval does not require every session recorded"
	case a.At.IsZero() || a.NB.Before(a.At):
		return "the approval's start is before its signing"
	case a.Until.Sub(a.At) > orgid.MaxCrossGrantLife:
		return fmt.Sprintf("the approval ends more than %s after its signing", orgid.MaxCrossGrantLife)
	case a.Who != req.Who || a.Where != req.Where || a.Service != req.Service:
		return "the approval names another request than the issuer holds"
	}
	return ""
}

// vendorGroup: who is group:<a group of the vendor's log> (nfltr access
// request --group): a cross request may ask for it instead of its person;
// the serving machine checks the engineer's key is in it (orgid
// BIND:xg.who).
func vendorGroup(who string) bool {
	g, ok := strings.CutPrefix(who, orgid.KindGroup+":")
	return ok && g != "" && !strings.ContainsAny(g, " /:\x00")
}
