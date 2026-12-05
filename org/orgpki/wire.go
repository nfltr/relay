// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// The organisation's relay mailboxes (spec/enrol/README.md).
// They carry nothing secret, and the relay can forge none of it: requests
// are bound to a token or signed by the current key, answers and CRLs are
// the issuer's signatures, the root is pinned or the recovery key's.
//
//   - EnrolMailbox: machines' requests (Request), which the issuer takes
//     and acknowledges.
//   - AnswersMailbox: the issuer's answers (Answer), each under its
//     request's id as replace key, kept a while; every machine reads them
//     and takes only its own.
//   - CRLMailbox: the issuer's newest CRL (CRLMessage), one replace key.
//   - RootMailbox: the organisation's current root and recovery
//     certificates (RootMessage), one replace key; after a rotation the
//     root is the recovery key's certificate of the new primary.
func EnrolMailbox(orgID string) string   { return "org." + orgID + ".enrol" }
func AnswersMailbox(orgID string) string { return "org." + orgID + ".answers" }

// VendorAnswersMailbox is where orgID's issuer answers the requests of
// another organisation, vendorID (its o-... id): a broadcast of its own
// for each one, which the relay gives to that organisation's account and
// to orgID's members only, so no vendor reads another's answers
// (the relay model Reach.tla XMemberOp; AnswersMailbox stays the
// members'). It carries the answer to each request and, once an approver
// signed, the grant and the issuer's certificate (Answer.Cert, Issuer):
// the vendor's machine reads its grant here, never in the organisation's
// status.
//
// OrgSenderPrefix and an organisation id are the sender of an envelope in
// EnrolMailbox that a machine of another relay account appended: the
// relay's stamp of the organisation that account bound, never the
// request's own word (a machine's sender is its machine id, which has
// no such form).
const OrgSenderPrefix = "org:"

// VendorAnswersMailbox: see above.
func VendorAnswersMailbox(orgID, vendorID string) string {
	return AnswersMailbox(orgID) + "." + vendorID
}

// VendorGrantMailbox is where an approver's machine of orgID answers
// request id of organisation vendorID with a direct grant (Answer.Direct,
// no issuer: client/orgid direct.go): a broadcast that machine holds,
// under the vendor's answers' name, so the relay gives it to that
// organisation's account and orgID's members alone, as it does them.
func VendorGrantMailbox(orgID, vendorID, id string) string {
	return VendorAnswersMailbox(orgID, vendorID) + "." + id
}
func RootMailbox(orgID string) string { return "org." + orgID + ".root" }

// MemberLogMailbox is where the issuer publishes the member log's chain
// (LogMessage).
func MemberLogMailbox(orgID string) string { return "org." + orgID + ".log" }

// LogMessage is MemberLogMailbox's message: the issuer's chain, genesis
// first. A holder takes only what its own copy pins (orgid.Verifier
// TakeLog): the relay and the issuer can withhold, never admit.
type LogMessage struct {
	Lines [][]byte `json:"lines"`
	// Checkpoint is the newest checkpoint the issuer carries (lane
	// CHECKPOINT; orgid.Verifier.TakeCheckpoint): nil, none.
	Checkpoint []byte `json:"checkpoint,omitempty"`
}

// Request is one message of EnrolMailbox: an enrolment (ID: its token id)
// or a renewal (ID: random, the machine's own).
type Request struct {
	ID    string        `json:"id"`
	Enrol *EnrolRequest `json:"enrol,omitempty"`
	Renew *RenewRequest `json:"renew,omitempty"`
	// SignIn is an enrolment by a person's sign-in (ID: random, the device's own).
	SignIn *SignInRequest `json:"sign_in,omitempty"`
	// Order is the root's order (order.go), posted by the root's machine
	// (nfltr org approve; ID: random).
	Order *SignedOrder `json:"order,omitempty"`
	// IssuerRenewal is the root's answer to the issuer's renewal request
	// (SignIssuerRenewal), posted by the root's machine (nfltr org approve
	// of a renew wish; ID: random). The answer carries the issuer's
	// certificate it installed (Answer.Issuer).
	IssuerRenewal *IssuerRenewal `json:"issuer_renewal,omitempty"`
	// People is an act on the roster (people.go), the root's or an
	// admin's machine's (ID: random).
	People *PeopleRequest `json:"people,omitempty"`
	// Policy is the root's access policy (policy.go), posted by the
	// root's machine (nfltr access allow; ID: random).
	Policy *orgid.SignedPolicy `json:"policy,omitempty"`
	// Grant is an act on a grant (grant.go): a member machine's request,
	// an approver's answer, a revoke (ID: random).
	Grant *GrantRequest `json:"grant,omitempty"`
	// Audit is a machine's session audit lines, sealed to the issuer
	// (sessionaudit.go; ID: the batch's log and last seq, so a retry is
	// answered as the first post was).
	Audit *AuditRequest `json:"audit,omitempty"`
	// Log is an entry of the member log to append (memberlog.go): any
	// signer's, signed on the head it holds (ID: random).
	Log *LogAppend `json:"log,omitempty"`
	// Checkpoint is a checkpoint of the member log for the issuer to
	// carry (memberlog.go): the root's or an admin's
	// machine's (ID: random).
	Checkpoint *CheckpointPost `json:"checkpoint,omitempty"`
	// KeyOffer is a passkey offered for enrolment as an approver key
	// (ID: the one the enrol link's secret gives, which the root's
	// machine waits on). The issuer hands it on in its answer.
	KeyOffer *KeyOffer `json:"key_offer,omitempty"`
}

// KeyOffer is a passkey its page offers the root for enrolment as an
// approver key (orglog.OpApproverKey; nfltr docs/design/phone-approve.md
// "Enrol"): Key (P-256 SPKI, base64), the WebAuthn RP id and origin it
// was made on, and MAC, the page's HMAC-SHA256 over them under the enrol
// link's one-time secret. The relay and the issuer carry it and vouch for
// nothing: the root's machine checks the MAC and signs the log entry.
type KeyOffer struct {
	Key    string `json:"key"`
	RPID   string `json:"rp_id"`
	Origin string `json:"origin"`
	MAC    []byte `json:"mac"`
}

// Valid reports whether o has the shape of an offer: bounded fields and
// a SHA-256 MAC. RPID empty: a phone app's key (orglog Passkey.App),
// offered through the page's API at Origin.
func (o KeyOffer) Valid() bool {
	return o.Key != "" && len(o.Key) <= 256 && len(o.RPID) <= 253 && o.Origin != "" && len(o.Origin) <= 512 && len(o.MAC) == 32 &&
		!strings.ContainsRune(o.Key+o.RPID+o.Origin, 0)
}

// KeyOfferID is the request id an enrol link's secret gives: what the
// page posts its offer under and the root's machine waits on. It tells
// nothing of the secret (SHA-256).
func KeyOfferID(secret []byte) string {
	sum := sha256.Sum256(append([]byte("nfltr-approver-enrol-id-v1\x00"), secret...))
	return "offer-" + hex.EncodeToString(sum[:16])
}

// SignedBy reports whether o's MAC is the one the holder of secret makes
// over its key, RP id and origin (KeyOfferMAC): the page that was given
// the enrol link made this offer, and nobody changed it on the way.
func (o KeyOffer) SignedBy(secret []byte) bool {
	return o.Valid() && hmac.Equal(o.MAC, KeyOfferMAC(secret, o.Key, o.RPID, o.Origin))
}

// KeyOfferMAC is HMAC-SHA256 (RFC 2104) under secret over
// "nfltr-approver-enrol-v1", key, rpID and origin, each ended by a zero
// byte (none holds one: Valid).
func KeyOfferMAC(secret []byte, key, rpID, origin string) []byte {
	m := hmac.New(sha256.New, secret)
	for _, f := range []string{"nfltr-approver-enrol-v1", key, rpID, origin} {
		m.Write([]byte(f))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// Answer is the issuer's answer to request ID: the certificate and the
// issuer's (the chain a machine serves), or why it refused. Every certificate comes
// with its SSH host certificate (HostCert; CheckHostCert on the machine).
type Answer struct {
	ID       string `json:"id"`
	Cert     []byte `json:"cert,omitempty"`
	Issuer   []byte `json:"issuer,omitempty"`
	HostCert []byte `json:"host_cert,omitempty"` // SSH wire form (Issuer.HostCert)
	// TokenMAC is an enrolment answer's MAC under its token (AnswerMAC):
	// the join takes no answer the relay made, under a root it holds the
	// keys of (spec/enrol/Join.tla InstallForged, mutant answer-unmacd).
	TokenMAC []byte `json:"token_mac,omitempty"`
	Refused  string `json:"refused,omitempty"`
	// SignInEnded: the refusal is ErrSignInEnded (the device signs in again).
	SignInEnded bool `json:"sign_in_ended,omitempty"`
	// Revoked is the name an order revoked; Moved the name a move order
	// moved (its new groups: the order's).
	Revoked string `json:"revoked,omitempty"`
	Moved   string `json:"moved,omitempty"`
	// Removal is what a people act's removal filed.
	Removal *Removal `json:"removal,omitempty"`
	// Policy is the number of the access policy the issuer holds after a
	// policy request (TakePolicy).
	Policy int64 `json:"policy,omitempty"`
	// Grant is what a grant act did (ApplyGrant).
	Grant *GrantAnswer `json:"grant,omitempty"`
	// Audit is where the issuer stands in the machine's audit log.
	Audit *AuditAnswer `json:"audit,omitempty"`
	// Log is where the member log stands after a log request or an
	// enrolment by an entry (a stale entry's answer carries the newer
	// entries); MemberLog an enrolment's whole chain (the machine's
	// log.jsonl).
	Log       *LogAnswer `json:"log,omitempty"`
	MemberLog [][]byte   `json:"member_log,omitempty"`
	// Checkpoint is the newest checkpoint of the member log the issuer
	// carries (an enrolment's: the machine's checkpoint file; lane
	// CHECKPOINT).
	Checkpoint []byte `json:"checkpoint,omitempty"`
	// KeyOffer is the passkey offer a key-offer request made, unchanged.
	KeyOffer *KeyOffer `json:"key_offer,omitempty"`
	// Direct is a direct grant an approver signed for a vendor's request
	// (orgid.SignedAct JSON; VendorGrantMailbox), with Issuer the
	// organisation's issuer the vendor presents beside it (the
	// revocation list the serving machine reads for it); unchecked here.
	Direct []byte `json:"direct,omitempty"`
}

// RootMessage is the organisation's current root and its recovery, and
// the root's CRL of issuers once the owner revoked one (SignIssuerCRL;
// machines take it by a higher Number only, orgid.Verifier.TakeIssuerCRL).
type RootMessage struct {
	Root     []byte `json:"root"`
	Recovery []byte `json:"recovery"`
	Issuers  []byte `json:"issuers,omitempty"`
}

// NameOfMachine is the enrolled name, not revoked, whose certificates
// carry machine id id, "" if none (the account-revocation tie-in).
func (i *Issuer) NameOfMachine(id string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	for name, n := range i.names {
		if id != "" && n.machineID == id && !n.revoked {
			return name
		}
	}
	return ""
}

// LastCRL is the Number and NextUpdate of the issuer's last CRL (0: none
// yet): the issuer signs the next before NextUpdate (Enrol.tla Republish).
func (i *Issuer) LastCRL() (number int64, next time.Time) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.crlNumber, i.crlNext
}

// CRLDue: a revocation or a new issuer certificate (a renewal) came after
// the last CRL, so its successor is due now, not at CRLEvery old (one
// refused with ErrIssuerExpired, signed once the issuer is renewed).
func (i *Issuer) CRLDue() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.crlDue
}
