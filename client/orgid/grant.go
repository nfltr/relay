// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Grants: just-in-time, time-limited, approved access to one service
// (spec/grant/Grant.tla Open, Tick, Deliver; spec/proverif/svc_access.pv
// query 1, BIND:svc.grantsig, BIND:svc.grantwho, BIND:svc.grantsvc). A grant
// is a short-lived certificate the organisation's issuer signs for the
// requester's own key once an approver approved the request (relay org
// orgpki Issuer.ApplyGrant), with one URI SAN nfltr://<org
// id>.internal/grant/<request>?who=..&where=..&service=..&by=.. (a
// short-lived certificate carrying the access, as Teleport's access requests
// and SSH certificates' validity windows do). The client presents it after
// its own certificate and its issuer's, inside the session's TLS; the
// serving agent admits by it only for the grant's principal and service,
// under the organisation's root, before its NotAfter, while it is not on the
// issuer's CRL and that CRL is fresh. Verifier.check refuses a grant as a
// machine's certificate.
//
// Once the serving machine holds the organisation's member log (root-held
// membership), the issuer's signature admits nothing: the grant URI
// carries the approval as the approver's machine signed it (GrantAct,
// SignedAct), and the serving machine checks it against the log: a key the
// log binds to a person the root's approvers entry names for that service
// and place, not the requester, over the requester's principal, the
// service, the place and the end (spec/proverif/rootheld.pv AgentGrant).
// The certificate is only its carrier; its issuer can still deny it (the
// CRL lists its serial).

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/relay/client/orglog"
)

const grantURIPath = "/grant/"

// GrantActPrefix is the domain of a grant act's signature (relay org
// orgpki GrantRequest).
const GrantActPrefix = "nfltr-org-grant-v1\x00"

// GrantAct is an act on a grant (relay org orgpki ApplyGrant): a request
// (ID a new random id, Where, Service, For, Reason), an approval or a
// denial of request ID (Digest: the SHA-256 of the request's signed body;
// an approval also names the request's Who, Where and Service and the
// grant's end, Until, so a serving machine checks it without the
// request), or a revoke of grant ID (its serial, hex).
type GrantAct struct {
	OrgID    string    `json:"org_id"`
	Act      string    `json:"act"`
	ID       string    `json:"id"`
	Who      string    `json:"who,omitempty"`
	Where    string    `json:"where,omitempty"`
	Service  string    `json:"service,omitempty"`
	ForS     int64     `json:"for_s,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Digest   string    `json:"digest,omitempty"`
	Until    time.Time `json:"until,omitzero"`
	NotAfter time.Time `json:"not_after"`
	// A cross-organisation approval (crossgrant.go) also names the
	// vendor's organisation (VOrg: its member log's genesis id), when it
	// was signed (At), its start (NB) and that every session is recorded
	// (Rec, RecSessions). Empty in any other act: its encoding unchanged.
	VOrg string    `json:"vorg,omitempty"`
	At   time.Time `json:"at,omitzero"`
	NB   time.Time `json:"nb,omitzero"`
	Rec  string    `json:"rec,omitempty"`
	// A cross-organisation request (Act request, VOrg set) carries the
	// requester's organisation's genesis entry: the customer's issuer and
	// approver show the id it names (VendorOrgID).
	Genesis string `json:"genesis,omitempty"`
	// Key: a direct grant's requester key (orglog.KeyID), with NB its
	// start: the requester's own key carries it, no issuer (direct.go).
	Key string `json:"key,omitempty"`
	// Intro: a request's nonce from the approver's QR it scanned (nfltr
	// access request --intro): an introduction, never an identity; the
	// approver's app takes it once, within 15 minutes of showing it.
	Intro string `json:"intro,omitempty"`
}

// SignedAct is a GrantAct's JSON bytes signed over GrantActPrefix and them:
// by the key of Cert, a member machine's certificate (the requester's, an
// approver's), or by the root (no Cert: the owner's revoke or deny).
type SignedAct struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
	Cert []byte `json:"cert,omitempty"`
	// Req: on an approval the issuer carries, the requester's own
	// SignedAct (JSON) of the request it answers; the approval's Digest
	// binds it, and a serving machine checks both (CheckGrant,
	// CheckCrossGrant). Not signed by the approver.
	Req []byte `json:"req,omitempty"`
	// Passkey: the act signed by an approver key's passkey instead (no
	// Sig, no Cert; VerifyPasskeyAct).
	Passkey *PasskeyAssertion `json:"passkey,omitempty"`
}

// The acts a serving machine reads (relay org orgpki GrantAsk, GrantApprove).
const (
	GrantRequestAct = "request"
	GrantApproveAct = "approve"
)

// MaxGrantFor bounds a request's duration: a grant is elevated access for
// a task, not a standing rule.
const MaxGrantFor = 7 * 24 * time.Hour

// Grant is what a grant certificate grants: Who (the requester's
// principal, "person:<email>" or "machine:<name>") may use Service at
// Where (a "group:" or "machine:" place) until Until, by request Request
// that the person By approved.
type Grant struct {
	Request string
	Who     string
	Where   string
	Service string
	By      string
	VOrg    string // a cross-organisation grant's vendor organisation (CheckCrossGrant)
	VID     string // and its organisation id (OrgIDOfRoot of the vendor's root)
	Serial  string // hex
	Until   time.Time
	// Approval: the approver's SignedAct (JSON) the grant was signed for,
	// carried in the URI's approval parameter: what a serving machine
	// holding the member log admits by (a string: Grant stays comparable).
	Approval string
}

// GrantURI is the URI SAN of a grant certificate of organisation orgID.
func GrantURI(orgID string, g Grant) *url.URL {
	q := url.Values{"who": {g.Who}, "where": {g.Where}, "service": {g.Service}, "by": {g.By}}
	if g.Approval != "" {
		q.Set("approval", base64.RawURLEncoding.EncodeToString([]byte(g.Approval)))
	}
	return &url.URL{Scheme: "nfltr", Host: Domain(orgID), Path: grantURIPath + g.Request, RawQuery: q.Encode()}
}

// GrantOf is the grant c carries, when it is a grant certificate: one
// nfltr URI SAN with the grant path, and nothing else naming a machine.
func GrantOf(c *x509.Certificate) (Grant, bool) {
	if len(c.URIs) != 1 || len(c.DNSNames) != 0 || len(c.EmailAddresses) != 0 {
		return Grant{}, false
	}
	u := c.URIs[0]
	req, ok := strings.CutPrefix(u.Path, grantURIPath)
	if !ok || u.Scheme != "nfltr" || req == "" {
		return Grant{}, false
	}
	q := u.Query()
	g := Grant{Request: req, Who: q.Get("who"), Where: q.Get("where"), Service: q.Get("service"), By: q.Get("by"),
		Serial: hex.EncodeToString(c.SerialNumber.Bytes()), Until: c.NotAfter}
	if a := q.Get("approval"); a != "" {
		b, err := base64.RawURLEncoding.DecodeString(a)
		if err != nil {
			return Grant{}, false
		}
		g.Approval = string(b)
	}
	return g, true
}

// isGrant: c has a grant URI SAN (any, however malformed): never a
// machine's certificate.
func isGrant(c *x509.Certificate) bool {
	return slices.ContainsFunc(c.URIs, func(u *url.URL) bool { return strings.HasPrefix(u.Path, grantURIPath) })
}

// PrincipalOf is a checked certificate's principal as a grant names it:
// its person, else its machine name.
func PrincipalOf(c Checked) string {
	if c.Person != "" {
		return KindPerson + ":" + c.Person
	}
	return KindMachine + ":" + c.Name
}

// grantPrincipal is whom the issuer makes a grant of client's request out
// to: its person, else the machine; the owner's own machines (a code from
// the root's machine: the log names the owner) as no person's, as the
// issuer does (orgpki grantSigner: a device's person is none for the
// owner's servers).
func (v *Verifier) grantPrincipal(client Checked) string {
	if client.Person == "owner@"+Domain(v.orgID) {
		client.Person = ""
	}
	return PrincipalOf(client)
}

// CheckGrant admits client (leaf, checked: client) to one of services on
// self by the grant certificate g it presented, issued by issuer: under
// the root (BIND:svc.grantsig), for leaf's key and client's principal
// (BIND:svc.grantwho), for self and one of services (BIND:svc.grantsvc),
// before its NotAfter, not on the issuer's CRL, that CRL fresh (Grant.tla
// Open). until is the earliest of the grant's, the CRL's, the chain's and
// the client's ends: the session's timer (Grant.tla Tick).
func (v *Verifier) CheckGrant(g, issuer, leaf *x509.Certificate, client, self Checked, services []string, now time.Time) (Grant, time.Time, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	gr, until, why, err := v.checkGrant(g, issuer, leaf, client, self, services, now)
	l := map[string]any{"ev": "admit", "o": v.orgID, "sn": gr.Serial, "who": gr.Who, "cwho": PrincipalOf(client), "where": gr.Where,
		"svc": gr.Service, "svcs": append([]string{}, services...), "until": gr.Until.Unix(), "t": now.Unix(), "ok": err == nil, "why": why, "u": until.Unix(),
		"num": 0, "next": 0, "rev": false}
	if crl := v.crls[KeyFingerprint(issuer.PublicKey)]; crl != nil {
		l["num"], l["next"], l["rev"] = crl.number.Int64(), crl.next.Unix(), crl.revoked[g.SerialNumber.String()]
	}
	grantTrace(l)
	return gr, until, err
}

// ApprovesAny reports whether the member-log key (orglog.KeyID) approves
// a grant to any service without being named its approver (owner
// decision 2026-11-29): an admin key the root delegated,
// the owner's own machine among them (nfltr org init, org init).
// A machine the log merely files under the owner (a server) is no admin
// (rootheld.pv AgentGrant, Grant.tla AnyApprovers).
func ApprovesAny(st *orglog.State, key string) bool {
	_, ok := st.Admits(key)
	_, admin := st.Admins[key]
	return ok && admin
}

func (v *Verifier) checkGrant(g, issuer, leaf *x509.Certificate, client, self Checked, services []string, now time.Time) (Grant, time.Time, string, error) {
	gr, ok := GrantOf(g)
	if !ok {
		return gr, time.Time{}, "format", errors.New("not a grant certificate")
	}
	if v.log == nil { // no log held, no one admitted
		return gr, time.Time{}, "log", fmt.Errorf("%w: no grant admitted", ErrNoMemberLog)
	}
	return v.checkApproval(g, gr, issuer, leaf, client, self, services, now)
}

// checkApproval is checkGrant: the approval gr carries, checked against
// the member log (rootheld.pv AgentGrant); the certificate g is only its
// carrier, under the organisation's root so that the issuer's CRL can
// deny its serial (BIND:svc.grantsig: a carrier the client
// signs itself, with a serial no CRL lists, outlived a revoke), restating
// the approval (BIND:svc.grantwho, BIND:svc.grantsvc: the issuer
// shortens, never names another). Callers hold mu.
func (v *Verifier) checkApproval(g *x509.Certificate, gr Grant, issuer, leaf *x509.Certificate, client, self Checked, services []string, now time.Time) (Grant, time.Time, string, error) {
	var sa SignedAct
	var a GrantAct
	if gr.Approval == "" || json.Unmarshal([]byte(gr.Approval), &sa) != nil { // BIND:rh.nogrant
		return gr, time.Time{}, "approval", errors.New("the grant carries no approval an approver signed: an issuer's signature admits nothing")
	}
	person, key, err := v.approver(sa)
	st := v.log.State()
	switch {
	case err != nil:
		return gr, time.Time{}, "approval", err
	case json.Unmarshal(sa.Body, &a) != nil || a.Act != GrantApproveAct || a.OrgID != v.orgID || a.ID != gr.Request || a.VOrg != "": // BIND:rh.apprall
		return gr, time.Time{}, "approval", errors.New("the approval is not this organisation's approval of the grant's request")
	case !slices.Contains(st.ApproversOf(a.Service, a.Where), person) && !ApprovesAny(st, key): // BIND:rh.apprpol
		return gr, time.Time{}, "approval", fmt.Errorf("%s is not an approver the root named for %s/%s", person, a.Where, a.Service)
	case a.Who == KindPerson+":"+person:
		return gr, time.Time{}, "approval", errors.New("an approver never approves their own request")
	case !bytes.Equal(g.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo), a.Who != v.grantPrincipal(client): // BIND:rh.grantwho
		return gr, time.Time{}, "who", fmt.Errorf("the grant is %s's, not %s's", a.Who, v.grantPrincipal(client))
	case !slices.Contains(services, a.Service) || !matches(a.Where, self): // BIND:rh.grantsvc
		return gr, time.Time{}, "service", fmt.Errorf("the grant is for %s/%s, not %s/%s", a.Where, a.Service, self.Name, strings.Join(services, ","))
	case !now.Before(a.Until) || !now.Before(g.NotAfter):
		return gr, time.Time{}, "expired", fmt.Errorf("the grant ended at %s", minTime(a.Until, g.NotAfter).UTC().Format(time.RFC3339))
	}
	if who, err := requestOf(sa, a, leaf); err != nil {
		return gr, time.Time{}, "request", err
	} else if who != "" && who != a.Who {
		return gr, time.Time{}, "who", fmt.Errorf("the approval names %s, its request %s", a.Who, who)
	}
	var next time.Time
	var why string
	if a.Key != "" { // a direct grant: no issuer in the path (direct.go)
		next, why, err = v.checkDirect(g, gr, a, key, issuer, leaf, now)
	} else {
		next, why, err = v.checkCarrier(g, gr, a, issuer, now)
	}
	if err != nil {
		return gr, time.Time{}, why, err
	}
	gr.By = person
	until := minTime(minTime(a.Until, g.NotAfter), minTime(next, client.Until))
	gr.Until = minTime(a.Until, g.NotAfter)
	return gr, until, "", nil
}

// requestOf checks the request approval a answers, as its requester
// signed it and sa carries it (Req), and returns the Who it asked for (""
// for its signer's own principal): signed by the session's key (leaf's),
// the request whose SHA-256 is a's Digest, of a's organisation, id,
// vendor, place and service, and a's end within the request's own: its
// NotAfter (asked, then open) plus its duration (nfltr
// spec/phoneapprove RequestBound: an approver, or a page signing for one,
// cannot stretch a grant past what was asked, whatever NotAfter a hostile
// issuer gives the carrier).
func requestOf(sa SignedAct, a GrantAct, leaf *x509.Certificate) (string, error) {
	var rs SignedAct
	var r GrantAct
	if len(sa.Req) == 0 || json.Unmarshal(sa.Req, &rs) != nil || json.Unmarshal(rs.Body, &r) != nil {
		return "", errors.New("the approval carries no request its requester signed")
	}
	rc, err := x509.ParseCertificate(rs.Cert)
	sum := sha256.Sum256(rs.Body)
	for_ := time.Duration(r.ForS) * time.Second
	switch {
	case err != nil || !bytes.Equal(rc.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) || !RootSigned(rc, append([]byte(GrantActPrefix), rs.Body...), rs.Sig):
		return "", errors.New("the approval's request is not signed by the session's key")
	case r.Act != GrantRequestAct || r.OrgID != a.OrgID || r.ID != a.ID || r.VOrg != a.VOrg:
		return "", errors.New("the approval's request is not a request of this organisation by the approval's id")
	case hex.EncodeToString(sum[:]) != a.Digest:
		return "", errors.New("the approval is not over the request it carries (digest)")
	case r.Where != a.Where || r.Service != a.Service:
		return "", fmt.Errorf("the approval is for %s/%s, its request for %s/%s", a.Where, a.Service, r.Where, r.Service)
	case for_ <= 0 || for_ > MaxGrantFor || a.Until.After(r.NotAfter.Add(for_)):
		return "", fmt.Errorf("the approval ends after its request's end %s", r.NotAfter.Add(for_).UTC().Format(time.RFC3339))
	}
	return r.Who, nil
}

// approver is the person the member log binds to the key (key) that
// signed sa (BIND:rh.apprmember): a machine key, or an approver key by
// its passkey (VerifyPasskeyAct; nfltr spec/phoneapprove RootChained,
// which is never an admin's: ApprovesAny); an act with neither is none.
// Callers hold mu.
func (v *Verifier) approver(sa SignedAct) (person, key string, err error) {
	if sa.Passkey != nil {
		k, err := VerifyPasskeyAct(v.log.State(), sa)
		if err != nil {
			return "", "", fmt.Errorf("the approval's signer: %w", err)
		}
		return k.Person, k.Key, nil
	}
	ac, err := x509.ParseCertificate(sa.Cert)
	if err != nil {
		return "", "", fmt.Errorf("the approval's signer: %w", err)
	}
	key, _ = orglog.KeyID(ac.PublicKey)
	m, ok := v.log.State().Admits(key)
	if !ok || m.Person == "" || !RootSigned(ac, append([]byte(GrantActPrefix), sa.Body...), sa.Sig) { // BIND:rh.apprmember
		return "", "", errors.New("the approval is not signed by a machine key the member log binds to a person")
	}
	return m.Person, key, nil
}

// checkCarrier checks g, the certificate carrying approval a: under the
// organisation's root through issuer, restating a, and its serial not on
// that issuer's CRL, which is fresh; next is the CRL's NextUpdate.
// Callers hold mu.
func (v *Verifier) checkCarrier(g *x509.Certificate, gr Grant, a GrantAct, issuer *x509.Certificate, now time.Time) (next time.Time, why string, err error) {
	chains, err := v.verify(g, issuer, "", now) // BIND:svc.grantsig
	switch {
	case err != nil:
		return time.Time{}, "chain", fmt.Errorf("the grant is not the organisation's: %w", err)
	case g.URIs[0].Host != Domain(v.orgID):
		return time.Time{}, "chain", errors.New("the grant is another organisation's")
	case gr.Who != a.Who: // BIND:svc.grantwho
		return time.Time{}, "who", fmt.Errorf("the grant names %s, its approval %s", gr.Who, a.Who)
	case gr.Where != a.Where || gr.Service != a.Service: // BIND:svc.grantsvc
		return time.Time{}, "service", fmt.Errorf("the grant names %s/%s, its approval %s/%s", gr.Where, gr.Service, a.Where, a.Service)
	}
	iss, err := issuerOf(chains[0])
	if err != nil {
		return time.Time{}, "chain", err
	}
	crl := v.crls[KeyFingerprint(iss.PublicKey)] // the grant's issuer: its CRL denies the serial
	switch {
	case crl == nil:
		return time.Time{}, "nocrl", errors.New("no CRL of the grant's issuer: fail closed")
	case !now.Before(crl.next): // the issuer's deny, as for its leaf
		return time.Time{}, "lapsed", errors.New("the issuer's CRL lapsed: fail closed for grants")
	case crl.revoked[g.SerialNumber.String()]: // the issuer's deny: the grant's serial listed
		return time.Time{}, "revoked", fmt.Errorf("grant %s was revoked", gr.Serial)
	}
	return crl.next, "", nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// AdmitClient is a serving machine's admission of a client (agent.Org
// CheckClient; Identity and relay org orgmachine.Machine): certs are the
// client's certificate, its issuer's and, when it holds one, a grant. The
// certificate is checked (chain, NotAfter, CRL), then a rule of rules
// admits it, else the grant does (CheckGrant). Four certificates are a
// vendor's engineer on a cross-organisation grant: its certificate, its
// issuer's, the grant and the grant's issuer (CheckCrossGrant); no rule
// applies to it.
func AdmitClient(ver *Verifier, rules *Rules, certs []*x509.Certificate, self Checked, services []string, now time.Time) (time.Time, error) {
	until, _, err := admitClient(ver, rules, certs, self, services, now)
	return until, err
}

// AdmittedBy is what admits certs at now, as AdmitClient decides it, in
// an audit record's words (relay client/orgaudit Record.By): "rule <who>
// <where> <service>" or "grant <request> by <approver>"; "" when nothing
// does.
func AdmittedBy(ver *Verifier, rules *Rules, certs []*x509.Certificate, self Checked, services []string, now time.Time) string {
	_, by, err := admitClient(ver, rules, certs, self, services, now)
	if err != nil {
		return ""
	}
	return by
}

// admitClient is AdmitClient with what admitted (AdmittedBy's words).
func admitClient(ver *Verifier, rules *Rules, certs []*x509.Certificate, self Checked, services []string, now time.Time) (time.Time, string, error) {
	if len(certs) == 4 { // a vendor's engineer: its leaf and issuer, the grant and the customer's issuer (crossgrant.go)
		g, until, err := ver.CheckCrossGrant(certs[2], certs[3], certs[0], certs[1], self, services, now)
		if err != nil {
			return time.Time{}, "", err
		}
		return until, "grant " + g.Request + " by " + g.By + " for " + g.VOrg + " (" + g.VID + ")", nil
	}
	if len(certs) == 1 { // a hosted member's leaf alone (chain.go): the rules of the delegation it is checked against
		id, err := ver.Check(certs[0], nil, Peer{}, now)
		if err != nil {
			return time.Time{}, "", err
		}
		until, rule, err := ver.hostedRules().admit(id, self, services, ver.Root(), now)
		return until, "rule " + rule.Who + " " + rule.Where + " " + rule.Service, err
	}
	if len(certs) != 2 && len(certs) != 3 {
		return time.Time{}, "", errNoChain
	}
	id, err := ver.Check(certs[0], certs[1], Peer{}, now)
	if err != nil {
		return time.Time{}, "", err
	}
	until, rule, err := rules.admit(id, self, services, ver.Root(), now)
	if err == nil || len(certs) == 2 {
		return until, "rule " + rule.Who + " " + rule.Where + " " + rule.Service, err
	}
	g, until, gerr := ver.CheckGrant(certs[2], certs[1], certs[0], id, self, services, now)
	if gerr != nil {
		return time.Time{}, "", fmt.Errorf("%w; its grant: %v", err, gerr)
	}
	return until, "grant " + g.Request + " by " + g.By, nil
}

// grantsIn are the grant certificates a signed status (relay org
// orgpki.SignedStatus, JSON) lists; unchecked (the serving agent checks
// the one presented).
func grantsIn(msg []byte) []*x509.Certificate {
	var sm struct {
		Body []byte `json:"body"`
	}
	var st struct {
		Grants []struct {
			Cert []byte `json:"cert"`
		} `json:"grants"`
	}
	if json.Unmarshal(msg, &sm) != nil || json.Unmarshal(sm.Body, &st) != nil {
		return nil
	}
	var cs []*x509.Certificate
	for _, g := range st.Grants {
		if c, err := x509.ParseCertificate(g.Cert); err == nil {
			cs = append(cs, c)
		}
	}
	return cs
}

// grantFor is the newest grant of the organisation's status in this
// machine's directory (status.json, the machine's keeper writes it) for
// this machine's key and service, unexpired at now: for the place where
// when there is one, else for any place (the server checks it).
func (m *Identity) grantFor(leaf *x509.Certificate, service, where string, now time.Time) *x509.Certificate {
	msg, err := os.ReadFile(filepath.Join(m.dir, StatusFile)) // #nosec G304 -- a file of the machine's own directory
	if err != nil {
		return nil
	}
	var best *x509.Certificate
	bestExact := false
	for _, c := range grantsIn(msg) {
		g, ok := GrantOf(c)
		if !ok || g.Service != service || !now.Before(c.NotAfter) || !bytes.Equal(c.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			continue
		}
		exact := g.Where == where
		if best == nil || exact && !bestExact || exact == bestExact && c.NotAfter.After(best.NotAfter) {
			best, bestExact = c, exact
		}
	}
	return best
}

// ClientCertificate is the client certificate of a session to service at
// where ("machine:<name>" or "group:<group>"): this machine's chain, and
// after it a grant it holds for that service (the newest unexpired one in
// the status of StatusFile), so a server's grant check sees it; without
// one, the chain alone (a rule admits it or nothing does).
func (m *Identity) ClientCertificate(service, where string) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert, err := m.Certificate()
		if err != nil || cert == nil || cert.Leaf == nil {
			return cert, err
		}
		g := m.grantFor(cert.Leaf, service, where, time.Now())
		if g == nil {
			g = m.directGrantFor(cert, m.orgID, service, where, time.Now())
		}
		if g == nil {
			return cert, nil
		}
		withGrant := *cert
		withGrant.Certificate = append(slices.Clip(cert.Certificate), g.Raw)
		return &withGrant, nil
	}
}
