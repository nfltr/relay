// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// Grants at the issuer (spec/grant/Grant.tla Request, Sign, Deny, Revoke, Publish;
// spec/proverif/svc_access.pv query 2, BIND:svc.apprall, BIND:svc.apprpol):
// a member machine asks for one service for a duration (nfltr access
// request), an approver the root's policy names for that service approves
// or denies it with their machine's key (nfltr access approve|deny), and
// the issuer signs a grant certificate (client/orgid grant.go) for the
// requester's key once per request, the approval over the whole request,
// never the requester's own. A deny is the request's final answer. A
// revoke (an approver of the service, the owner, a removal of the
// grant's person or machine) lists the grant's serial on every CRL until
// the grant ends. The relay carries every act and can withhold or replay
// one; a replay changes nothing (the request id is answered once) and it
// can forge none.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// The acts of a GrantAct.
const (
	GrantAsk     = "request"
	GrantApprove = "approve"
	GrantDeny    = "deny"
	GrantRevoke  = "revoke"
)

// MaxGrantFor bounds a request's duration: a grant is elevated access for
// a task, not a standing rule (nfltr access allow is that); serving
// machines check it too (orgid CheckGrant).
const MaxGrantFor = orgid.MaxGrantFor

// GrantAct is an act on a grant (orgid.GrantAct: a serving machine that
// holds the member log checks an approval itself).
type GrantAct = orgid.GrantAct

// GrantRequest is a GrantAct's JSON bytes signed (orgid.SignedAct): by the
// key of Cert, a member machine's certificate (the requester's, an
// approver's), or by the root (no Cert: the owner's revoke or deny).
type GrantRequest = orgid.SignedAct

const grantPrefix = orgid.GrantActPrefix

// SignGrant signs a, void OrderLife after now: with key, the machine
// key of cert, or the root's when cert is nil (the caller showed the owner
// what it signs).
func SignGrant(a GrantAct, key crypto.Signer, cert []byte, now time.Time) (GrantRequest, error) {
	a.NotAfter = now.Add(OrderLife).UTC()
	body, err := json.Marshal(a)
	if err != nil {
		return GrantRequest{}, err
	}
	var opts crypto.SignerOpts = crypto.SHA256
	if _, ok := key.Public().(ed25519.PublicKey); ok && cert != nil {
		opts = crypto.Hash(0)
	}
	sig, err := crypto.SignMessage(key, rand.Reader, append([]byte(grantPrefix), body...), opts)
	if err != nil {
		return GrantRequest{}, fmt.Errorf("signature: %w", err)
	}
	return GrantRequest{Body: body, Sig: sig, Cert: cert}, nil
}

// GrantEntry is a grant line's part of the issuer's log (Entry.Grant).
type GrantEntry struct {
	ID      string    `json:"id"`
	Who     string    `json:"who,omitempty"`
	Where   string    `json:"where,omitempty"`
	Service string    `json:"service,omitempty"`
	ForS    int64     `json:"for_s,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	Digest  string    `json:"digest,omitempty"`
	Serial  string    `json:"serial,omitempty"`
	Until   time.Time `json:"until,omitzero"`
	// A cross-organisation request's (crossgrant.go): the vendor's member
	// log genesis id, its organisation id and its genesis entry.
	VOrg    string `json:"vorg,omitempty"`
	VID     string `json:"vid,omitempty"`
	Genesis string `json:"genesis,omitempty"`
	// Req: a request's own SignedAct (JSON), carried with its approval
	// so a serving machine binds the approval to it (orgid CheckGrant).
	Req string `json:"req,omitempty"`
	// Intro: the QR nonce the request carries (orgid GrantAct.Intro).
	Intro string `json:"intro,omitempty"`
}

type grantReq struct {
	GrantEntry
	name     string // the requester's machine
	key      crypto.PublicKey
	at, void time.Time
	answered string // "", "granted", "denied"
	by       string
	// revoked: a revoke of the request was logged: its direct grants
	// (client/orgid DirectSerial) are listed until the latest any can end.
	revoked bool
}

// directEnd is the latest end of a direct grant of r: an approval ends
// within its request's void plus its duration (client/orgid requestOf).
func (r *grantReq) directEnd() time.Time { return r.void.Add(time.Duration(r.ForS) * time.Second) }

type grantRec struct {
	GrantEntry
	by      string
	revoked bool
	cert    []byte
}

// grants is the grant part of the issuer's state, replayed from its log.
type grants struct {
	reqs   map[string]*grantReq // by request id
	issued map[string]*grantRec // by serial (hex)
	// cut: the serials the last applied removal revoked, for its trace
	// (traceCut); Open clears them.
	cut []string
}

func (g *grants) init() {
	if g.reqs == nil {
		g.reqs, g.issued = map[string]*grantReq{}, map[string]*grantRec{}
	}
}

func (g *grants) apply(e Entry) error {
	g.init()
	ge := e.Grant
	switch e.Act {
	case ActGrantAsk:
		c, err := x509.ParseCertificate(e.Cert)
		if err != nil {
			return fmt.Errorf("a grant request's certificate: %w", err)
		}
		g.reqs[ge.ID] = &grantReq{GrantEntry: *ge, name: e.Name, key: c.PublicKey, at: e.Time, void: e.NotAfter}
	case ActGrant:
		if r := g.reqs[ge.ID]; r != nil {
			r.answered, r.by = "granted", e.Actor
		}
		g.issued[ge.Serial] = &grantRec{GrantEntry: *ge, by: e.Actor, cert: e.Cert}
	case ActGrantDeny:
		if r := g.reqs[ge.ID]; r != nil {
			r.answered, r.by = "denied", e.Actor
		}
	case ActGrantRevoke:
		if ge.Serial == "" { // a request's revoke: every grant carrying it, and the request answered
			for _, sn := range g.carriers(ge.ID) {
				g.issued[sn].revoked = true
			}
			if r := g.reqs[ge.ID]; r != nil {
				r.revoked = true
				if r.answered == "" {
					r.answered, r.by = "revoked", e.Actor
				}
			}
		} else if r := g.issued[ge.Serial]; r != nil {
			r.revoked = true
			if q := g.reqs[r.ID]; q != nil { // its request's direct grant too: the requester's carrier has its own serial (spec/crossgrant revoke-undelivered)
				q.revoked = true
			}
		}
	}
	return nil
}

// revokeOf revokes every grant of who (a removed person, a revoked
// machine: "person:<email>", "machine:<name>") and voids their requests.
func (g *grants) revokeOf(who string) {
	g.init()
	for sn, r := range g.issued {
		if r.Who == who && !r.revoked {
			r.revoked = true
			g.cut = append(g.cut, sn)
		}
	}
	for _, r := range g.reqs {
		if r.Who == who && r.answered == "" {
			r.answered = "void"
		}
	}
}

// revokeApprovedBy revokes every grant person approved (a removed
// approver: People.tla NoGrantOfRemoved, mutant removal-keeps-approvals).
func (g *grants) revokeApprovedBy(person string) {
	g.init()
	for sn, r := range g.issued {
		if r.by == person && !r.revoked {
			r.revoked = true
			g.cut = append(g.cut, sn)
		}
	}
}

var grantIDRE = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`) })

// grantSigner is the member machine that signed r (its name and person)
// or "" for the root, or why it is refused: a certificate in the log,
// unexpired, not revoked or retired, whose key signed. Callers hold mu.
func (i *Issuer) grantSigner(r GrantRequest, now time.Time) (name, person string, cert *x509.Certificate, why string) {
	msg := append([]byte(grantPrefix), r.Body...)
	if r.Cert == nil {
		if !verifyRootSig(i.root, msg, r.Sig) {
			return "", "", nil, "not the organisation root's signature"
		}
		return "", "", nil, ""
	}
	c, err := x509.ParseCertificate(r.Cert)
	if err != nil {
		return "", "", nil, "the signer's certificate: " + err.Error()
	}
	sn := hex.EncodeToString(c.SerialNumber.Bytes())
	sum := sha256.Sum256(r.Cert)
	rec := i.certs[sn]
	if rec == nil || rec.digest != hex.EncodeToString(sum[:]) {
		return "", "", nil, "the signer's certificate is not in the issuer's log"
	}
	n := i.names[rec.name]
	switch {
	case !now.Before(rec.notAfter) || n.revoked || n.isRetired(sn):
		return "", "", nil, "the signer's certificate is expired, revoked or retired"
	case !verifyRenewSig(c.PublicKey, msg, r.Sig):
		return "", "", nil, "not signed by the certificate's key"
	}
	return rec.name, n.dev.Person, c, ""
}

// passkeySigner is the approver key that signed r with a passkey: its
// name ("passkey <KeyID prefix>") and person, or why it is refused: one
// the member log the issuer sequences admits, its WebAuthn assertion
// valid (orgid.VerifyPasskeyAct). Callers hold mu.
func (i *Issuer) passkeySigner(r GrantRequest) (name, person, why string) {
	if !i.held() {
		return "", "", "the issuer holds no member log: no passkey is enrolled"
	}
	k, err := orgid.VerifyPasskeyAct(i.mlog.log.State(), r)
	if err != nil {
		return "", "", err.Error()
	}
	return "passkey " + k.Key[:12], k.Person, ""
}

// GrantAnswer is what a grant act did: the request it names, the grant
// signed (Serial, Until) for an approval.
type GrantAnswer struct {
	Request string    `json:"request"`
	Serial  string    `json:"serial,omitempty"`
	Until   time.Time `json:"until,omitzero"`
	// VID and Cert are of another organisation's request: the id of the
	// organisation that asked (its answers go to VendorAnswersMailbox) and,
	// for an approval, the grant signed (DER).
	VID  string `json:"vid,omitempty"`
	Cert []byte `json:"cert,omitempty"`
	// Denied: the act denied Request (the issuer's service tells another
	// organisation its request's denial: orgenrol CrossDenied).
	Denied bool `json:"denied,omitempty"`
}

// ApplyGrant applies a signed grant act (Grant.tla Request, Sign, Deny,
// Revoke). An approval returns the grant it signed.
func (i *Issuer) ApplyGrant(r GrantRequest, now time.Time) (GrantAnswer, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	var a GrantAct
	var name, person, why string
	var cert *x509.Certificate
	passkey := r.Passkey != nil
	if passkey {
		name, person, why = i.passkeySigner(r)
		if why == "" && json.Unmarshal(r.Body, &a) != nil {
			why = "the act is not a grant act"
		}
	} else if json.Unmarshal(r.Body, &a) == nil && a.Act == GrantAsk && a.VOrg != "" && r.Cert != nil {
		name, person, cert, why = crossAskSigner(r, now) // a machine of another organisation: not in this log
	} else if name, person, cert, why = i.grantSigner(r, now); why == "" {
		if err := json.Unmarshal(r.Body, &a); err != nil {
			why = "the act: " + err.Error()
		}
	}
	switch {
	case why != "":
	case a.OrgID != i.orgID:
		why = fmt.Sprintf("the act is of organisation %q, not %s", a.OrgID, i.orgID)
	case !now.Before(a.NotAfter) || a.NotAfter.Sub(now) > OrderLife:
		why = "the act is void (until " + a.NotAfter.UTC().Format(time.RFC3339) + ")"
	}
	refusal := Entry{Time: now, Name: name, Actor: person}
	if why != "" {
		return GrantAnswer{}, i.refuse(refusal, why)
	}
	i.grants.init()
	if passkey { // an approver key answers as its person, a named approver: no admin, never the owner (nfltr docs/design/phone-approve.md)
		if where, service, ok := i.grants.placeOf(a); ok {
			if k, _ := i.mlog.log.State().ApproverKeyOf(r.Passkey.Key); !k.InScope(where, service) { // spec/phoneapprove ScopedOnly
				return GrantAnswer{}, i.refuse(refusal, orgid.OutOfScope(k, where, service).Error())
			}
		}
		switch a.Act {
		case GrantApprove, GrantDeny:
			return i.grantAnswer(a, r, name, person, false, false, now)
		case GrantRevoke:
			return i.grantRevoke(a, person, false, false, now)
		}
		return GrantAnswer{}, i.refuse(refusal, "a passkey approves, denies or revokes; it requests nothing")
	}
	switch a.Act {
	case GrantAsk:
		if a.VOrg != "" {
			return i.crossAsk(a, r, name, person, cert, now)
		}
		return i.grantAsk(a, r, name, person, cert, now)
	case GrantApprove, GrantDeny:
		person, anyService := i.approverOf(person, cert)
		return i.grantAnswer(a, r, name, person, cert == nil, anyService, now)
	case GrantRevoke:
		person, anyService := i.approverOf(person, cert)
		return i.grantRevoke(a, person, cert == nil, anyService, now)
	}
	return GrantAnswer{}, i.refuse(refusal, "no grant act "+a.Act)
}

// placeOf is the place (WHERE, SERVICE) the request or grant a names
// is of: a request by id, else a grant by serial; ok false for neither
// (the act is refused on its own then).
func (g *grants) placeOf(a GrantAct) (where, service string, ok bool) {
	if r := g.reqs[a.ID]; r != nil {
		return r.Where, r.Service, true
	}
	if a.Act == GrantRevoke {
		if gr := g.issued[a.ID]; gr != nil {
			return gr.Where, gr.Service, true
		}
	}
	return "", "", false
}

// grantAsk logs a request of a member machine (Grant.tla Request): who is
// its person, else the machine. Callers hold mu.
func (i *Issuer) grantAsk(a GrantAct, r GrantRequest, name, person string, cert *x509.Certificate, now time.Time) (GrantAnswer, error) {
	who := orgid.PrincipalOf(orgid.Checked{Name: name, Person: person})
	sum := sha256.Sum256(r.Body)
	e := Entry{Time: now, Act: ActGrantAsk, Name: name, Actor: person, Cert: r.Cert, NotAfter: now.Add(OrderLife),
		Grant: &GrantEntry{ID: a.ID, Who: who, Where: a.Where, Service: a.Service, ForS: a.ForS, Reason: a.Reason, Digest: hex.EncodeToString(sum[:]), Req: requestJSON(r), Intro: a.Intro}}
	for_ := time.Duration(a.ForS) * time.Second
	switch {
	case cert == nil:
		return GrantAnswer{}, i.refuse(e, "a request is a member machine's (its key signs it)")
	case !grantIDRE().MatchString(a.ID) || i.grants.reqs[a.ID] != nil || i.grants.issued[a.ID] != nil: // a revoke by id names one thing
		return GrantAnswer{}, i.refuse(e, "the request id is not a new one")
	case !validPlace(a.Where) || a.Service == "" || a.Service == orgid.AnyService || strings.ContainsAny(a.Service, " /:\x00"):
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("%s/%s is not one service of a machine or a group", a.Where, a.Service))
	case for_ <= 0 || for_ > MaxGrantFor:
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("a grant is for more than 0 and at most %s", MaxGrantFor))
	case len(a.Reason) > 200:
		return GrantAnswer{}, i.refuse(e, "the reason is longer than 200 bytes")
	case a.Intro != "" && !introRE().MatchString(a.Intro):
		return GrantAnswer{}, i.refuse(e, "the intro is not a QR's nonce: scan the approver's QR again (nfltr access request --intro)")
	case a.Intro != "" && i.grants.introUsed(a.Intro):
		return GrantAnswer{}, i.refuse(e, "that QR was used already (a QR works once): ask the approver to show a new one, then scan it")
	}
	if err := i.commit(e); err != nil {
		return GrantAnswer{}, err
	}
	grantLine(map[string]any{"ev": "req", "o": i.orgID, "id": a.ID, "who": who, "where": a.Where, "svc": a.Service, "d": a.ForS, "t": now.Unix()})
	return GrantAnswer{Request: a.ID}, nil
}

// introRE is a QR's nonce: 16 bytes, base64url (spec/phoneapprove ShowQr).
var introRE = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`) })

// introUsed: a request carried nonce n already (spec/phoneapprove
// IntroOnce: a QR works once; the approver's app checks it too).
func (g *grants) introUsed(n string) bool {
	for _, r := range g.reqs {
		if r.Intro == n {
			return true
		}
	}
	return false
}

// requestJSON is r, a request, as the issuer logs it to carry it with its
// approval: its body, signature and certificate.
func requestJSON(r GrantRequest) string {
	b, _ := json.Marshal(GrantRequest{Body: r.Body, Sig: r.Sig, Cert: r.Cert})
	return string(b)
}

func validPlace(s string) bool {
	k, n, ok := strings.Cut(s, ":")
	return ok && n != "" && (k == orgid.KindGroup || k == orgid.KindMachine) && !strings.ContainsAny(n, " /:\x00")
}

// approverOf is who answers by cert's machine (a member's, or nil: the
// root): its person in the member log the issuer sequences (now
// the log, not the certificate, says whose a machine is: one enrolled
// before people is the owner's there), and whether its key approves any
// service (orgid.ApprovesAny: an admin's, the owner's own machine among
// them).
// Without a log, the certificate's person. Callers hold mu.
func (i *Issuer) approverOf(person string, cert *x509.Certificate) (string, bool) {
	if cert == nil || !i.held() {
		return person, false
	}
	key, err := orglog.KeyID(cert.PublicKey)
	if err != nil {
		return person, false
	}
	st := i.mlog.log.State()
	if m, ok := st.Admits(key); ok {
		return m.Person, orgid.ApprovesAny(st, key)
	}
	return person, false
}

// notApprover is the refusal of name (person's machine; "" the root)
// answering a request at where/service: for a machine of no person, what
// to run.
func (i *Issuer) notApprover(name, person, where, service string) string {
	switch {
	case name == "": // the root's own act
		return fmt.Sprintf("the root is not an approver of %s/%s: it names them (nfltr access approvers); approve on a machine of the owner, of an admin, or of an approver", where, service)
	case person != "":
		return fmt.Sprintf("%s is not an approver of %s/%s: approve on an admin's machine (the root's is one), or have the root name them (nfltr access approvers)", person, where, service)
	case !i.held():
		return fmt.Sprintf("machine %s belongs to no person, so it approves nothing: on the root's machine run %s (it makes the root's machine an admin, which approves any request), then approve again", name, orgid.StartLogCommand)
	}
	return fmt.Sprintf("machine %s is not in the organisation's member log, so it approves nothing: approve on a machine of the owner, of an admin, or of an approver of %s/%s (nfltr access approvers)", name, where, service)
}

// grantAnswer is an approver's approval or denial of a request, or the
// owner's denial (Grant.tla Sign, Deny): the request open, the act over
// its whole body, the signer an approver the root's policy names for its
// service, or one who approves any (anyService: an admin's machine, the
// owner's own among them), and not the requester. An approval signs the grant: the
// requester's key and principal, the request's service, until now plus the
// request's duration (capped by the issuer certificate's NotAfter).
// Callers hold mu.
func (i *Issuer) grantAnswer(a GrantAct, r GrantRequest, name, person string, owner, anyService bool, now time.Time) (GrantAnswer, error) {
	req := i.grants.reqs[a.ID]
	act := map[string]string{GrantApprove: ActGrant, GrantDeny: ActGrantDeny}[a.Act]
	e := Entry{Time: now, Act: act, Actor: person, Grant: &GrantEntry{ID: a.ID}}
	if owner {
		e.ActorRole = RoleOwner
	}
	var pol orgid.Policy
	if i.policy != nil {
		pol, _ = orgid.VerifyPolicy(*i.policy, i.root, i.orgID) // taken verified (TakePolicy)
	}
	switch {
	case req == nil:
		return GrantAnswer{}, i.refuse(e, "no such request")
	case req.answered != "": // Grant.tla Sign: ap.id \notin used (issuer-no-replay-set, issuer-signs-denied)
		return GrantAnswer{}, i.refuse(e, "request "+a.ID+" was answered already ("+req.answered+")")
	case !now.Before(req.void):
		return GrantAnswer{}, i.refuse(e, "request "+a.ID+" expired unanswered")
	case a.Digest != req.Digest: // BIND:svc.apprall
		return GrantAnswer{}, i.refuse(e, "the act is not over the request the issuer holds")
	case !(owner && a.Act == GrantDeny) && !anyService && !pol.Approves(person, req.Where, req.Service): // BIND:svc.apprpol (Grant.tla issuer-any-approver)
		return GrantAnswer{}, i.refuse(e, i.notApprover(name, person, req.Where, req.Service))
	// CrossGrant.tla CustomerOnly (approver-any-service): a serving machine
	// admits no admin's cross-organisation approval (client/orgid
	// crossSigner), so the issuer signs none.
	case a.Act == GrantApprove && req.VOrg != "" && !pol.Approves(person, req.Where, req.Service):
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("request %s is of another organisation (%s): only an approver the root named for %s/%s approves it, an admin's machine alone does not; on the root's machine run nfltr access approvers %s/%s %s, then approve again",
			a.ID, req.VID, req.Where, req.Service, strings.TrimPrefix(req.Where, orgid.KindMachine+":"), req.Service, person))
	case !owner && req.Who == orgid.KindPerson+":"+person: // Grant.tla self-approve
		return GrantAnswer{}, i.refuse(e, "an approver never answers their own request")
	case req.VOrg == "" && (i.names[req.name] == nil || i.names[req.name].revoked):
		return GrantAnswer{}, i.refuse(e, "the requester "+req.name+" is revoked")
	case a.Act == GrantApprove && (a.Who != "" && a.Who != req.Who || a.Where != "" && a.Where != req.Where || a.Service != "" && a.Service != req.Service):
		return GrantAnswer{}, i.refuse(e, "the approval names another request than the issuer holds")
	case a.Act == GrantApprove:
		if why := crossApprovalWhy(a, req); why != "" {
			return GrantAnswer{}, i.refuse(e, why)
		}
	}
	if a.Act == GrantDeny {
		if err := i.commit(e); err != nil {
			return GrantAnswer{}, err
		}
		grantLine(map[string]any{"ev": "deny", "o": i.orgID, "id": a.ID, "by": person, "t": now.Unix()})
		return GrantAnswer{Request: a.ID, VID: req.VID, Denied: true}, nil
	}
	if err := i.unexpired(now); err != nil {
		return GrantAnswer{}, err
	}
	until := now.Add(time.Duration(req.ForS) * time.Second) // Grant.tla dur-from-request: the request's, never the act's
	if i.cert.NotAfter.Before(until) {
		until = i.cert.NotAfter
	}
	var approval []byte // the approver's own act, for a serving machine that holds the member log (orgid checkApproval)
	if !a.Until.IsZero() {
		if a.Until.Before(until) {
			until = a.Until
		}
		var err error
		r.Req = []byte(req.Req) // the request it answers, as its requester signed it (orgid requestOf)
		if approval, err = json.Marshal(r); err != nil {
			return GrantAnswer{}, err
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return GrantAnswer{}, err
	}
	serial.SetBit(serial, 126, 1) // positive, 16 bytes: its hex is its log key
	who := req.Who
	g := orgid.Grant{Request: a.ID, Who: who, Where: req.Where, Service: req.Service, By: person, Approval: string(approval), VOrg: req.VOrg}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, NotBefore: now, NotAfter: until, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{orgid.GrantURI(i.orgID, g)},
	}, i.cert, req.key, i.key)
	if err != nil {
		return GrantAnswer{}, err
	}
	e.Cert = der
	e.Grant = &GrantEntry{ID: a.ID, Who: who, Where: req.Where, Service: req.Service, ForS: req.ForS, Serial: hex.EncodeToString(serial.Bytes()), Until: until, VOrg: req.VOrg, VID: req.VID}
	if err := i.commit(e); err != nil {
		return GrantAnswer{}, err
	}
	ap := []string{}
	for _, x := range pol.Approvers {
		if x.Where == req.Where && x.Service == req.Service {
			ap = append(ap, x.People...)
		}
	}
	grantLine(map[string]any{"ev": "sign", "o": i.orgID, "id": a.ID, "sn": e.Grant.Serial, "who": req.Who, "where": req.Where, "svc": req.Service,
		"by": person, "ap": ap, "any": anyService, "until": until.Unix(), "t": now.Unix()})
	ans := GrantAnswer{Request: a.ID, Serial: e.Grant.Serial, Until: until}
	if req.VOrg != "" {
		ans.VID, ans.Cert = req.VID, der
	}
	return ans, nil
}

// grantRevoke revokes grant a.ID (its serial): by an approver of its
// service, its holder's person, or the owner (Grant.tla Revoke). It is on
// every CRL from the next until it ends. Callers hold mu.
func (i *Issuer) grantRevoke(a GrantAct, person string, owner, anyService bool, now time.Time) (GrantAnswer, error) {
	if req := i.grants.reqs[a.ID]; req != nil && i.grants.issued[a.ID] == nil {
		return i.requestRevoke(req, person, owner, anyService, now)
	}
	g := i.grants.issued[a.ID]
	e := Entry{Time: now, Act: ActGrantRevoke, Actor: person, Grant: &GrantEntry{Serial: a.ID}}
	if owner {
		e.ActorRole = RoleOwner
	}
	var pol orgid.Policy
	if i.policy != nil {
		pol, _ = orgid.VerifyPolicy(*i.policy, i.root, i.orgID)
	}
	switch {
	case g == nil:
		return GrantAnswer{}, i.refuse(e, "no such grant")
	case g.revoked:
		return GrantAnswer{}, i.refuse(e, "grant "+a.ID+" is revoked already")
	case !owner && !anyService && !pol.Approves(person, g.Where, g.Service) && g.Who != orgid.KindPerson+":"+person:
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("%q may not revoke a grant of %s/%s: an approver of it, its holder, an admin or the owner may", person, g.Where, g.Service))
	}
	e.Grant.ID = g.ID
	if err := i.commit(e); err != nil {
		return GrantAnswer{}, err
	}
	grantLine(map[string]any{"ev": "revoke", "o": i.orgID, "sn": a.ID, "t": now.Unix()})
	return GrantAnswer{Request: g.ID, Serial: a.ID, Until: g.Until}, nil
}

// requestRevoke revokes request req (Grant.tla Revoke by request,
// spec/phoneapprove Revoke, RevokeTakes): every grant carrying it is
// listed on every CRL until it ends, and an open request is answered, so
// none carries it again. By an approver of its service, its holder's
// person, an admin or the owner. Callers hold mu.
func (i *Issuer) requestRevoke(req *grantReq, person string, owner, anyService bool, now time.Time) (GrantAnswer, error) {
	e := Entry{Time: now, Act: ActGrantRevoke, Actor: person, Grant: &GrantEntry{ID: req.ID}}
	if owner {
		e.ActorRole = RoleOwner
	}
	var pol orgid.Policy
	if i.policy != nil {
		pol, _ = orgid.VerifyPolicy(*i.policy, i.root, i.orgID)
	}
	sns := i.grants.carriers(req.ID)
	switch {
	case req.answered == "revoked" || req.answered == "denied" || req.answered == "void":
		return GrantAnswer{}, i.refuse(e, "request "+req.ID+" is "+req.answered+" already")
	case req.answered == "" && !now.Before(req.directEnd()): // until then an approver's direct grant of it may run
		return GrantAnswer{}, i.refuse(e, "request "+req.ID+" expired unanswered")
	case req.answered == "granted" && len(sns) == 0:
		return GrantAnswer{}, i.refuse(e, "every grant of request "+req.ID+" is revoked already")
	case !owner && !anyService && !pol.Approves(person, req.Where, req.Service) && req.Who != orgid.KindPerson+":"+person:
		return GrantAnswer{}, i.refuse(e, fmt.Sprintf("%q may not revoke a request for %s/%s: an approver of it, its holder, an admin or the owner may", person, req.Where, req.Service))
	}
	if err := i.commit(e); err != nil {
		return GrantAnswer{}, err
	}
	if len(sns) == 0 {
		grantLine(map[string]any{"ev": "deny", "o": i.orgID, "id": req.ID, "by": person, "t": now.Unix()})
	}
	for _, sn := range sns {
		grantLine(map[string]any{"ev": "revoke", "o": i.orgID, "sn": sn, "t": now.Unix()})
	}
	return GrantAnswer{Request: req.ID}, nil
}

// carriers are the serials of the grants carrying request id that are
// not revoked, sorted. Callers hold mu.
func (g *grants) carriers(id string) []string {
	var sns []string
	for sn, r := range g.issued {
		if r.ID == id && !r.revoked {
			sns = append(sns, sn)
		}
	}
	slices.Sort(sns)
	return sns
}

// traceCut traces the grants the act just committed revoked with its
// person or machine (Grant.tla Revoke). Callers hold mu.
func (i *Issuer) traceCut(now time.Time) {
	slices.Sort(i.grants.cut)
	for _, sn := range i.grants.cut {
		grantLine(map[string]any{"ev": "revoke", "o": i.orgID, "sn": sn, "t": now.Unix()})
	}
	i.grants.cut = nil
}

// grantSerials are the serials of revoked grants not ended at now, for
// the CRL (Grant.tla RevokeBound); direct maps those of direct grants to
// their request (the trace's direct). Callers hold mu.
func (i *Issuer) grantSerials(now time.Time) (sns []string, direct map[string]string) {
	direct = map[string]string{}
	for sn, g := range i.grants.issued {
		if g.revoked && now.Before(g.Until) {
			sns = append(sns, sn)
		}
	}
	for id, r := range i.grants.reqs { // direct grants (spec/proverif/approvedirect.pv): the hosted list is their revocations' fallback
		if r.revoked && now.Before(r.directEnd()) {
			sn := hex.EncodeToString(orgid.DirectSerial(i.orgID, id).Bytes())
			sns, direct[sn] = append(sns, sn), id
		}
	}
	slices.Sort(sns)
	return sns, direct
}

// StatusGrantRequest is an open request, for its approvers (nfltr access
// grants, approve, deny): Digest is what an answer signs.
type StatusGrantRequest struct {
	ID      string    `json:"id"`
	Who     string    `json:"who"`
	Where   string    `json:"where"`
	Service string    `json:"service"`
	ForS    int64     `json:"for_s"`
	Reason  string    `json:"reason,omitempty"`
	At      time.Time `json:"at"`
	Void    time.Time `json:"void"`
	Digest  string    `json:"digest"`
	// A cross-organisation request (crossgrant.go): the vendor's member
	// log genesis id, the organisation id its genesis entry names (the
	// approver's machine checks it again from Genesis) and that entry.
	VOrg    string `json:"vorg,omitempty"`
	VID     string `json:"vid,omitempty"`
	Genesis string `json:"genesis,omitempty"`
	// Req: the request as its requester signed it (SignedAct JSON): an
	// approver's machine signs a direct grant to its key (orgid
	// DirectCarrier), checking it against Digest.
	Req string `json:"req,omitempty"`
}

// StatusGrant is a grant in force: its certificate, which its holder
// presents (client/orgid Identity.ClientCertificate).
type StatusGrant struct {
	Serial  string    `json:"serial"`
	Request string    `json:"request"`
	Who     string    `json:"who"`
	Where   string    `json:"where"`
	Service string    `json:"service"`
	By      string    `json:"by"`
	Until   time.Time `json:"until"`
	Cert    []byte    `json:"cert"`
	VOrg    string    `json:"vorg,omitempty"` // a cross-organisation grant's vendor (log genesis id)
	VID     string    `json:"vid,omitempty"`  // and its organisation id
}

// statusGrants are the open requests and the grants in force at now, at
// most MaxStatusMembers each (more: truncated). Callers hold mu.
func (i *Issuer) statusGrants(now time.Time) (reqs []StatusGrantRequest, gs []StatusGrant, truncated bool) {
	reqs, gs = []StatusGrantRequest{}, []StatusGrant{}
	for _, r := range i.grants.reqs {
		if r.answered == "" && now.Before(r.void) {
			if len(reqs) == MaxStatusMembers {
				truncated = true
				break
			}
			reqs = append(reqs, StatusGrantRequest{ID: r.ID, Who: r.Who, Where: r.Where, Service: r.Service, ForS: r.ForS, Reason: r.Reason, At: r.at, Void: r.void, Digest: r.Digest, VOrg: r.VOrg, VID: r.VID, Genesis: r.Genesis, Req: r.Req})
		}
	}
	for _, g := range i.grants.issued {
		if !g.revoked && now.Before(g.Until) {
			if len(gs) == MaxStatusMembers {
				truncated = true
				break
			}
			gs = append(gs, StatusGrant{Serial: g.Serial, Request: g.ID, Who: g.Who, Where: g.Where, Service: g.Service, By: g.by, Until: g.Until, Cert: g.cert, VOrg: g.VOrg, VID: g.VID})
		}
	}
	slices.SortFunc(reqs, func(a, b StatusGrantRequest) int { return a.At.Compare(b.At) })
	slices.SortFunc(gs, func(a, b StatusGrant) int { return strings.Compare(a.Serial, b.Serial) })
	return reqs, gs, truncated
}
