// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/nfltr/relay/client/orghosted"
	"github.com/nfltr/relay/client/orglog"
)

// ErrLogDisagrees: the leaf the issuer signed names another machine,
// person or groups than the member log's entry for its key.
var ErrLogDisagrees = errors.New("org: issuer certificate disagrees with the log")

// checkRotation: a new root is the recovery key's certificate of the
// organisation's root name (enrol.pv query 8, mutant rotate-by-primary),
// a CA, newer than the root it replaces, for another key.
func checkRotation(c, recovery, current *x509.Certificate, orgID string) error {
	if err := c.CheckSignatureFrom(recovery); err != nil {
		return fmt.Errorf("not signed by the recovery key: %w", err)
	}
	if id, err := OrgIDOfRoot(c); err != nil || id != orgID {
		return fmt.Errorf("not a root of %s", orgID)
	}
	if !c.IsCA || !c.BasicConstraintsValid {
		return errors.New("not a CA")
	}
	if !c.NotBefore.After(current.NotBefore) {
		return errors.New("not newer than the current root (an older rotation replayed): to rotate, run nfltr org rotate again; it signs a root newer than the current one")
	}
	if bytes.Equal(c.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo) {
		return errors.New("the same key as the current root")
	}
	return nil
}

type crlState struct {
	number  *big.Int
	this    time.Time // ThisUpdate: CRLStale
	next    time.Time
	revoked map[string]bool // serials, by their big.Int text
}

// Verifier is the check every client and service runs on an organisation
// peer (nfltr's decision doc "Formats", Verifier check): the chain to the root it
// trusts (with the issuer's name constraints and NotAfter), the name, the
// groups, and the issuer's current CRL. It fails closed: no CRL, or one
// past its NextUpdate, admits nothing under that issuer.
type Verifier struct {
	mu       sync.Mutex
	orgID    string
	root     *x509.Certificate
	recovery *x509.Certificate
	crls     map[string]*crlState // by issuer key fingerprint
	issuers  *crlState            // the root's CRL of issuers (nil: none taken; serials of issuer certificates)
	floorCRL int64                // the newest CRL number this machine took under the root (MarksFile)
	seen     time.Time            // the newest ThisUpdate taken: a clock before it fails closed (MarksFile)
	// log: the organisation's member log this machine holds (TakeLog,
	// LogFile). A key is admitted only when the log admits it, with the
	// log's machine, person and groups (root-held membership section
	// 2); nil: none taken, no one admitted (the issuer writes the log
	// at every join).
	log *orglog.Log
	// grantRevs: the revokes of direct grants taken (TakeGrantRevoke), by
	// request id: the signers' KeyIDs, or "root".
	grantRevs map[string]map[string]bool
	revLines  map[string][]byte // the revokes taken, as signed, by request id and signer: gossiped
	// cp: the newest checkpoint of the log this machine took
	// (TakeCheckpoint, CheckpointFile). Once it has
	// lapsed, or with none, no one is admitted (MemberLog.tla Fresh).
	cp *orglog.Checkpoint
	// vendors: the verifiers of the vendor organisations a
	// cross-organisation grant names, by the genesis id of each one's log
	// (Vendor, crossgrant.go).
	vendors map[string]*Verifier
	// wanted: the vendor organisations a grant this machine's root or an
	// approver signed names, until each one's latest end: only these are
	// taken from a client's head exchange (TakeVendor).
	wanted map[string]time.Time
	// approvers: the keys whose direct grants this machine checked, until
	// each one's latest end: their revoke mailboxes are followed
	// (HeldApprovers, followRevokes).
	approvers map[string]time.Time
	// foreign: v is another organisation's, as a vendor's machine holds
	// its customer's (Foreign): it holds no member log.
	foreign bool
	// hosted: the delegations of the organisation's hosted issuer this
	// machine took (UseHosted): a certificate presented with no issuer is
	// checked against the newest (the relay server's
	// spec/HostedIssuer/README.md, Chain format). Nil: refused.
	hosted     *HostedVerifier
	hostedPath string // its file (UseHosted)
	// stamp: the hosted signer's newest stamp over the issuer's CRL this
	// machine took (TakeStamp): a hosted certificate is admitted only
	// under one at most orghosted.StampLife old (the relay server's
	// spec/HostedIssuer/HostedRemove.tla Admit). Nil: none, refused.
	stamp *orghosted.SignedStamp
}

// UseHosted makes v check a certificate presented with no issuer against
// the newest delegation of its root it holds, persisted at path (none
// when the file does not exist, or holds no delegation of the root v
// trusts now: a rotated-out root's is dropped).
func (v *Verifier) UseHosted(path string) error {
	v.mu.Lock()
	v.hostedPath = path
	err := v.openHosted()
	v.mu.Unlock()
	if err != nil {
		return err
	}
	// The stamp taken before a restart (TakeStamp keeps it): checked as
	// taken at its own time; its age is every Check's (stampOK). One that
	// no longer verifies is dropped: the relay's next comes.
	if b, err := os.ReadFile(path + StampSuffix); err == nil { // #nosec G304 -- the caller's own state file
		var a orghosted.StampAnswer
		var s orghosted.Stamp
		if json.Unmarshal(b, &a) == nil && json.Unmarshal(a.Stamp.Body, &s) == nil {
			_ = v.takeStamp(a, s.At, false)
		}
	}
	return nil
}

// StampSuffix names the file beside the delegation file (UseHosted) that
// keeps the newest stamp taken across a restart.
const StampSuffix = ".stamp"

// openHosted opens v's delegation file under the root v trusts. Callers
// hold mu.
func (v *Verifier) openHosted() error {
	h, err := NewHostedVerifier(v.root, v.hostedPath)
	if errors.Is(err, orghosted.ErrDelegation) {
		if err := os.Remove(v.hostedPath); err != nil {
			return err
		}
		h, err = NewHostedVerifier(v.root, v.hostedPath)
	}
	if err != nil {
		return err
	}
	v.hosted = h
	return nil
}

// TakeDelegation takes a root-signed delegation (from the relay, or the
// chain element of a member's certificate file) when it is newer than the
// one v holds (orghosted.Verifier.Take); never one v does not check
// against: a hosted certificate is checked against the newest held, not
// the delegation its chain carries (HostedIssuer.tla
// peer-uses-chain-version).
func (v *Verifier) TakeDelegation(sd orghosted.SignedDelegation) (bool, error) {
	v.mu.Lock()
	h := v.hosted
	v.mu.Unlock()
	if h == nil {
		return false, errors.New("org: this machine does not check hosted certificates (UseHosted)")
	}
	return h.Take(sd)
}

// NewVerifier pins an organisation from its root's and recovery's
// fingerprints (the first-use values provisioned with a token) and their
// certificates (fetched through the relay, checked here).
func NewVerifier(root, recovery *x509.Certificate, rootFP, recoveryFP string) (*Verifier, error) {
	if Fingerprint(root) != rootFP || Fingerprint(recovery) != recoveryFP {
		return nil, errors.New("the root or recovery certificate is not the pinned one")
	}
	orgID, err := OrgIDOfRoot(root)
	if err != nil {
		return nil, err
	}
	if err := recovery.CheckSignatureFrom(recovery); err != nil {
		return nil, fmt.Errorf("recovery certificate: %w", err)
	}
	if recovery.Subject.CommonName != rootCNPrefix+orgID+recoverySuffix {
		return nil, errors.New("the recovery certificate is not this organisation's")
	}
	return &Verifier{orgID: orgID, root: root, recovery: recovery, crls: map[string]*crlState{}}, nil
}

// verify checks c's chain to the root the verifier trusts (its one anchor),
// through issuer when c is a leaf: signatures, NotAfter, the issuer's
// NameConstraints, and dnsName when given. Callers hold mu.
func (v *Verifier) verify(c, issuer *x509.Certificate, dnsName string, now time.Time) ([][]*x509.Certificate, error) {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(v.root)
	if issuer != nil {
		inter.AddCert(issuer)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: dnsName, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	chains, err := c.Verify(opts)
	if err != nil {
		return nil, err
	}
	// A chain through an issuer the root's CRL of issuers lists: every
	// check of one (Check, Issued: a join's or a renewal's answer; TakeCRL's
	// of the issuer itself, the certificate the root signed at any chain
	// position, review S4) refuses it (OrgHosted.tla Admit,
	// RevokedIssuerRefused).
	if ch := chains[0]; len(ch) >= 2 && v.issuers != nil && v.issuers.revoked[ch[len(ch)-2].SerialNumber.String()] {
		return nil, errors.New("the root revoked this issuer (its CRL of issuers)")
	}
	return chains, nil
}

// TakeCRL takes issuer's CRL: signed by an issuer under the trusted root,
// newer than the one held (Enrol.tla accept-older-crl), not lapsed.
func (v *Verifier) TakeCRL(der []byte, issuer *x509.Certificate, now time.Time) error {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, err := v.verify(issuer, nil, "", now); err != nil {
		return fmt.Errorf("CRL issuer: %w", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("CRL: %w", err)
	}
	if crl.Number == nil {
		return errors.New("CRL has no number")
	}
	if crl.Number.Cmp(big.NewInt(v.floorCRL)) < 0 {
		return fmt.Errorf("CRL %s is older than the newest this machine took (%d): a replay", crl.Number, v.floorCRL)
	}
	if err := v.clockOK(now); err != nil {
		return err
	}
	if !now.Before(crl.NextUpdate) {
		traceLine(map[string]any{"ev": "take", "v": traceID(v), "k": KeyFingerprint(issuer.PublicKey), "num": crl.Number.Int64(), "next": crl.NextUpdate.Unix(), "t": now.Unix(), "rev": []string{}, "ok": false})
		return errors.New("CRL is past its NextUpdate")
	}
	fp := KeyFingerprint(issuer.PublicKey)
	rev := []string{}
	for _, e := range crl.RevokedCertificateEntries {
		rev = append(rev, hex.EncodeToString(e.SerialNumber.Bytes()))
	}
	line := map[string]any{"ev": "take", "v": traceID(v), "k": fp, "num": crl.Number.Int64(), "next": crl.NextUpdate.Unix(), "t": now.Unix(), "rev": rev, "ok": false}
	if held := v.crls[fp]; held != nil && crl.Number.Cmp(held.number) <= 0 {
		traceLine(line)
		return fmt.Errorf("CRL %s is not newer than the one held (%s): a replay", crl.Number, held.number)
	}
	s := &crlState{number: crl.Number, this: crl.ThisUpdate, next: crl.NextUpdate, revoked: map[string]bool{}}
	for _, e := range crl.RevokedCertificateEntries {
		s.revoked[e.SerialNumber.String()] = true
	}
	v.crls[fp] = s
	v.seen = maxTime(v.seen, crl.ThisUpdate)
	line["ok"] = true
	traceLine(line)
	return nil
}

// TakeStamp takes the hosted signer's stamp and the issuer CRL it covers
// (the relay server's spec/HostedIssuer/HostedRemove.tla PeerTake): the
// stamp signed by the delegate key of the version v holds, fresh
// (orghosted.Held.VerifyStamp), over this CRL (its hash and number), the
// CRL signed by an issuer the root certified (valid when it signed), its
// number not lower than the highest v has seen (a replay or a rollback).
// The CRL is taken past its NextUpdate: the stamp is its freshness. A
// stamp older than the one held is no error: the newer stands.
func (v *Verifier) TakeStamp(a orghosted.StampAnswer, now time.Time) error {
	return v.takeStamp(a, now, true)
}

// takeStamp is TakeStamp; keep writes the stamp beside the delegation file.
func (v *Verifier) takeStamp(a orghosted.StampAnswer, now time.Time, keep bool) error {
	crl, err := x509.ParseRevocationList(a.CRL)
	if err != nil {
		return fmt.Errorf("the stamped CRL: %w", err)
	}
	issuer, err := x509.ParseCertificate(a.Issuer)
	if err != nil {
		return fmt.Errorf("the stamped CRL's issuer: %w", err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.hosted == nil || v.hosted.Held() == nil {
		return errors.New("org: a CRL stamp, and no delegation of the hosted issuer to check it against")
	}
	s, err := v.hosted.Held().VerifyStamp(a.Stamp, now, clockSkew)
	if err != nil {
		return err
	}
	if !bytes.Equal(s.CRLHash, orghosted.CRLHash(a.CRL)) || crl.Number == nil || crl.Number.Cmp(big.NewInt(s.Number)) != 0 {
		return fmt.Errorf("%w: the CRL stamp is not over this CRL", orghosted.ErrDelegation)
	}
	if _, err := v.verify(issuer, nil, "", crl.ThisUpdate); err != nil {
		return fmt.Errorf("the stamped CRL's issuer: %w", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("the stamped CRL: %w", err)
	}
	if hi := v.highestCRL(); s.Number < hi {
		return fmt.Errorf("%w: the CRL stamp is over CRL %d, older than the newest this machine has seen (%d): a rollback", orghosted.ErrDelegation, s.Number, hi)
	}
	if v.stamp != nil {
		if old, err := v.hosted.Held().VerifyStamp(*v.stamp, now, clockSkew); err == nil && (old.Number > s.Number || old.Number == s.Number && !s.At.After(old.At)) {
			return nil
		}
	}
	fp := KeyFingerprint(issuer.PublicKey)
	if held := v.crls[fp]; held == nil || crl.Number.Cmp(held.number) > 0 {
		st := &crlState{number: crl.Number, this: crl.ThisUpdate, next: crl.NextUpdate, revoked: map[string]bool{}}
		for _, e := range crl.RevokedCertificateEntries {
			st.revoked[e.SerialNumber.String()] = true
		}
		v.crls[fp] = st
	}
	v.floorCRL = max(v.floorCRL, s.Number)
	ss := a.Stamp
	v.stamp = &ss
	if keep && v.hostedPath != "" {
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		return writeFile(v.hostedPath+StampSuffix, b)
	}
	return nil
}

// highestCRL is the newest CRL number v has seen: taken, stamped, or
// named by a checkpoint (floorCRL). Callers hold mu.
func (v *Verifier) highestCRL() int64 {
	n := v.floorCRL
	for _, c := range v.crls {
		n = max(n, c.number.Int64())
	}
	return n
}

// stampOK is the stamp rule for a hosted certificate (HostedRemove.tla
// Admit): v holds a stamp of the hosted signer, signed by the delegate key
// of the version it holds now, at most orghosted.StampLife old, over a CRL
// number not lower than the highest v has seen. It returns when the stamp
// lapses. Callers hold mu.
func (v *Verifier) stampOK(now time.Time) (time.Time, error) {
	if v.stamp == nil {
		return time.Time{}, errors.New("org: this machine holds no stamp of the hosted signer over the issuer's CRL: fail closed (it comes from the relay with the delegation; nfltr status says whether this machine reaches it)")
	}
	s, err := v.hosted.Held().VerifyStamp(*v.stamp, now, clockSkew)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: fail closed until the relay's hosted signer stamps the CRL again (nfltr status says whether this machine reaches the relay)", err)
	}
	if hi := v.highestCRL(); s.Number < hi { // a rollback: HostedRemove.tla lower-number
		return time.Time{}, fmt.Errorf("%w: the CRL stamp is over CRL %d, older than the newest this machine has seen (%d): fail closed until a stamp over it", orghosted.ErrDelegation, s.Number, hi)
	}
	return s.At.Add(orghosted.StampLife), nil
}

// CRLStale is a warning when the newest CRL v holds was signed CRLWarnAge
// or more before now: the issuer re-signs it every hour, so it stopped or
// its CRL does not reach this machine, and every organisation session is
// refused once the CRL lapses (spec/enrol/CrlCarriers.tla Warn). Nil while
// it is younger, or when v holds none (Check's nocrl says that).
func (v *Verifier) CRLStale(now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	var newest *crlState
	for _, s := range v.crls {
		if newest == nil || s.this.After(newest.this) {
			newest = s
		}
	}
	if newest == nil || now.Sub(newest.this) < CRLWarnAge {
		return nil
	}
	return fmt.Errorf("the organisation's CRL this machine holds was signed %s ago (the issuer re-signs it every hour) and lapses at %s: from then every organisation session is refused. Keep nfltr org serve running on the issuer's machine (nfltr org status there says why it is not), and check this machine reaches its relay (nfltr status)",
		now.Sub(newest.this).Round(time.Minute), newest.next.UTC().Format(time.RFC3339))
}

// TakeIssuerCRL takes the root's CRL of issuers (signed by the root v trusts,
// newer than the one held. A chain through an issuer certificate it lists
// is refused from then on, so a session held under it is cut at its next
// check (OrgHosted.tla Deliver, RevokedIssuerRefused). Not fail-closed: a
// verifier with none admits as before, and one past its NextUpdate still
// counts (a revocation does not lapse; an issuer's own NotAfter bounds a
// withheld one).
func (v *Verifier) TakeIssuerCRL(der []byte) error {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	rev := []string{}
	for _, e := range crl.RevokedCertificateEntries {
		rev = append(rev, hex.EncodeToString(e.SerialNumber.Bytes()))
	}
	line := map[string]any{"ev": "itake", "v": traceID(v), "num": int64(0), "rev": rev, "ok": false, "why": "sig"}
	err = crl.CheckSignatureFrom(v.root)
	if err == nil && crl.Number == nil {
		err = errors.New("no number")
	}
	if err != nil {
		traceLine(line)
		return fmt.Errorf("CRL of issuers: %w", err)
	}
	line["num"], line["why"] = crl.Number.Int64(), ""
	if v.issuers != nil && crl.Number.Cmp(v.issuers.number) <= 0 {
		traceLine(line)
		return fmt.Errorf("CRL of issuers %s is not newer than the one held (%s): a replay", crl.Number, v.issuers.number)
	}
	s := &crlState{number: crl.Number, next: crl.NextUpdate, revoked: map[string]bool{}}
	for _, e := range crl.RevokedCertificateEntries {
		s.revoked[e.SerialNumber.String()] = true
	}
	v.issuers = s
	line["ok"] = true
	traceLine(line)
	return nil
}

// TakeLog merges member-log lines (LogFile, a join's answer, a peer's)
// into the log v holds; changed when it holds an entry it did not. The
// first take pins the log: one with a genesis whose root, or whose
// current root after a rotate, is the root v trusts; from then a line of
// another log is refused (orglog Merge). A malformed line is refused, the
// rest taken. Lines it cannot pin leave v holding an empty log, which
// admits no one: a machine whose log.jsonl is not its organisation's fails
// closed, never back to the leaf's word.
func (v *Verifier) TakeLog(lines [][]byte) (changed bool, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	l, n := v.log, -1 // a log pinned now is a change
	if l == nil {
		if l, err = v.pinLog(lines); err != nil {
			v.log = orglog.New("")
			return true, err
		}
	} else {
		n = len(l.Lines())
	}
	err = l.Merge(lines...)
	if v.log == nil {
		v.log = l
	}
	return len(l.Lines()) > n, err
}

// pinLog is a new log of lines' genesis, when it names v's root. Callers
// hold mu.
func (v *Verifier) pinLog(lines [][]byte) (*orglog.Log, error) {
	root, err := orglog.EncodeKey(v.root.PublicKey)
	if err != nil {
		return nil, err
	}
	rootID, err := orglog.KeyID(v.root.PublicKey)
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		e, err := orglog.Parse(line)
		if err != nil || e.Op != orglog.OpGenesis {
			continue
		}
		var g orglog.Genesis
		if json.Unmarshal(e.Body, &g) != nil {
			continue
		}
		l := orglog.New(e.ID())
		_ = l.Merge(lines...) // the errors are TakeLog's
		if g.Root != root && l.State().Root != rootID {
			return nil, errors.New("org: the member log is not of the root this machine trusts")
		}
		return l, nil
	}
	return nil, errors.New("org: the member log has no genesis")
}

// LogLines are every entry of the member log v holds, on every branch
// (LogFile; a peer's head exchange): nil when it holds none.
func (v *Verifier) LogLines() [][]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return nil
	}
	return v.log.Lines()
}

// logAdmits is step 1 of root-held membership's check: the log v holds
// admits leaf's key, and leaf names the machine, person and groups of the
// log's entry for it (step 4: else ErrLogDisagrees); the machine is the
// entry's. A leaf that names no person agrees with the entry's person (a
// machine the issuer enrolled by a token, before the log: the log gives
// every machine a person). ok and nil without a log. Callers hold mu.
func (v *Verifier) logAdmits(leaf *x509.Certificate) (*orglog.Machine, string, error) {
	if v.log == nil { // the issuer writes the log at every join: none held admits no one
		return nil, "log", fmt.Errorf("%s: %w", leaf.Subject.CommonName, ErrNoMemberLog)
	}
	key, err := orglog.KeyID(leaf.PublicKey)
	if err != nil {
		return nil, "log", err
	}
	m, ok := v.log.State().Admits(key)
	switch {
	case !ok:
		return nil, "log", fmt.Errorf("%s: the organisation's member log does not admit its key", leaf.Subject.CommonName)
	case m.Machine != leaf.Subject.CommonName || PersonOf(leaf) != "" && m.Person != PersonOf(leaf) || !sameSet(m.Groups, leaf.Subject.OrganizationalUnit):
		return nil, "disagree", fmt.Errorf("%w: the certificate names %q, person %q, groups %v; the log %q, person %q, groups %v",
			ErrLogDisagrees, leaf.Subject.CommonName, PersonOf(leaf), leaf.Subject.OrganizationalUnit, m.Machine, m.Person, m.Groups)
	}
	return &m, "", nil
}

func sameSet(a, b []string) bool { return subset(a, b) && subset(b, a) }

// TakeCheckpoint takes a checkpoint line (orglog.Checkpoint) when it is
// newer than the one v holds (or that one is no longer valid: its signer
// undelegated, the root rotated) and v holds what it names: the head, as a
// valid entry of its log, and a CRL of issuers at least as new as the one
// it names (MemberLog.tla CpTakes). Its time is its signer's clock (the
// root's or an admin's: one running ahead extends its own checkpoint by as
// much). taken: v holds it now. A refused one changes nothing.
func (v *Verifier) TakeCheckpoint(line []byte, _ time.Time) (taken bool, err error) {
	c, err := orglog.ParseCheckpoint(line)
	if err != nil {
		return false, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return false, errors.New("org: a checkpoint, and no member log to check it against")
	}
	if err := v.log.CheckCheckpoint(c); err != nil {
		return false, err
	}
	if n := c.IssuersNumber(); n.Sign() > 0 && (v.issuers == nil || v.issuers.number.Cmp(n) < 0) {
		return false, fmt.Errorf("org: the checkpoint names the root's CRL of issuers %s, which this machine does not hold yet", n)
	}
	if v.cp != nil && !c.Time().After(v.cp.Time()) && v.log.CheckCheckpoint(v.cp) == nil {
		return false, nil
	}
	v.cp = c
	v.floorCRL = max(v.floorCRL, c.CRLNumber()) // a stamp over an older CRL is a rollback (HostedRemove.tla Checkpoint)
	return true, nil
}

// ErrNotAdmin: a key that is neither the root's nor an admin's in the
// member log v holds signs no checkpoint.
var ErrNotAdmin = errors.New("org: this machine's key is neither the root nor an admin in the member log: it signs no checkpoint")

// SignCheckpoint is s's checkpoint (orglog.SignCheckpoint) of the head of
// v's log and the CRL of issuers v holds, at now: an admin machine's
// renewal. ErrNotAdmin when s is neither the root nor
// an admin in v's log.
func (v *Verifier) SignCheckpoint(s crypto.Signer, now time.Time) ([]byte, error) {
	id, err := orglog.KeyID(s.Public())
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return nil, ErrNotAdmin
	}
	st := v.log.State()
	if _, admin := st.Admins[id]; id != st.Root && !admin {
		return nil, ErrNotAdmin
	}
	var issuers *big.Int
	if v.issuers != nil {
		issuers = v.issuers.number
	}
	c := orglog.NewCheckpoint(v.log, issuers, now)
	if n := v.highestCRL(); n > 0 { // members learn the newest CRL number: a stamp over an older one is a rollback
		c.CRL = strconv.FormatInt(n, 10)
	}
	return orglog.SignCheckpoint(s, c)
}

// Checkpoint is the line of the newest checkpoint v holds (nil: none).
func (v *Verifier) Checkpoint() []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cp == nil {
		return nil
	}
	return v.cp.Line()
}

// CheckpointTime is when the checkpoint v holds was signed and when it
// lapses; ok false when v holds none that is valid.
func (v *Verifier) CheckpointTime() (at, until time.Time, ok bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cp == nil || v.log == nil || v.log.CheckCheckpoint(v.cp) != nil {
		return time.Time{}, time.Time{}, false
	}
	return v.cp.Time(), v.cp.Until(), true
}

// fresh is the checkpoint rule (MemberLog.tla Fresh): v's newest
// checkpoint is valid and has not lapsed at now; it returns when it
// lapses. Callers hold mu.
func (v *Verifier) fresh(now time.Time) (time.Time, error) {
	switch {
	case v.cp == nil:
		return time.Time{}, errors.New("org: this machine holds no checkpoint of its organisation's member log: fail closed (an admin machine signs one; it comes from the relay and from every member session)")
	case v.log.CheckCheckpoint(v.cp) != nil:
		return time.Time{}, errors.New("org: the checkpoint this machine holds is no longer valid (its signer undelegated, or the root rotated): fail closed until a newer one")
	case !now.Before(v.cp.Until()):
		return time.Time{}, fmt.Errorf("org: the newest checkpoint this machine holds (signed %s) lapsed at %s: no admin machine renewed it, or the relay withholds it: fail closed",
			v.cp.At, v.cp.Until().UTC().Format(time.RFC3339))
	}
	return v.cp.Until(), nil
}

// TakeRotation takes a new root: the recovery key's cross-signed
// certificate. The old root, its issuers and their CRLs are dropped, so
// nothing under it checks again (Enrol.tla keep-old-root).
func (v *Verifier) TakeRotation(der []byte) error {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := checkRotation(c, v.recovery, v.root, v.orgID); err != nil {
		return err
	}
	v.root, v.crls, v.issuers, v.floorCRL, v.hosted, v.stamp = c, map[string]*crlState{}, nil, 0, nil, nil
	if v.hostedPath != "" { // the old root's delegation is dropped; the new root's is taken from now
		_ = v.openHosted()
	}
	traceLine(map[string]any{"ev": "rotate", "v": traceID(v)})
	return nil
}

// Peer is what a verifier asks of a peer: Name, a client's (the machine it
// dials; "" for a service); Group, a service's required group ("" for a
// client); Users and Apps, a service's persons and apps (allow_user,
// allow_app: the peer's PersonOf and AppOf must be listed; nil admits any,
// devices without them too).
type Peer struct {
	Name  string
	Group string
	Users []string
	Apps  []string
}

// Checked is a checked peer. Until is when the check lapses (the earliest
// NotAfter of the verified chain, the issuer's and the root's included,
// and the CRL's NextUpdate): a session ends then (Enrol.tla Tick,
// OrgHosted.tla DelegationBound).
type Checked struct {
	Name      string
	Groups    []string
	MachineID string
	Person    string // PersonOf: "" for a machine enrolled for no person
	App       string // AppOf: "" for a machine enrolled for no app
	Serial    *big.Int
	Until     time.Time
}

// Check verifies a peer's certificate and its issuer at now.
func (v *Verifier) Check(leaf, issuer *x509.Certificate, want Peer, now time.Time) (Checked, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var h orghosted.Held // the delegation version a hosted certificate was checked against
	id, why, err := v.check(leaf, issuer, want, now, &h)
	k, is, ie := "", "", int64(0)
	switch {
	case issuer != nil:
		k, is, ie = KeyFingerprint(issuer.PublicKey), hex.EncodeToString(issuer.SerialNumber.Bytes()), issuer.NotAfter.Unix()
	case h.Delegate != nil: // a hosted certificate: the delegation version is its issuer, ending at its end
		k, is, ie = KeyFingerprint(ed25519.PublicKey(h.Delegate)), fmt.Sprintf("hosted-%d", h.Number), h.Until.Unix()
	}
	u := int64(0)
	if err == nil {
		u = id.Until.Unix()
	}
	traceLine(map[string]any{"ev": "check", "v": traceID(v), "k": k, "s": hex.EncodeToString(leaf.SerialNumber.Bytes()),
		"exp": leaf.NotAfter.Unix(), "t": now.Unix(), "ok": err == nil, "why": why, "is": is, "ie": ie, "u": u, "hosted": h.Delegate != nil})
	return id, err
}

// check is Check under mu; why classifies a refusal for the trace (Enrol.tla
// Valid: expired, nocrl, lapsed, revoked; chain, name, group, user, app:
// outside it); held is set to the delegation version a hosted certificate
// was checked against.
func (v *Verifier) check(leaf, issuer *x509.Certificate, want Peer, now time.Time, held *orghosted.Held) (Checked, string, error) {
	if isGrant(leaf) { // a grant (grant.go) is never a machine's certificate
		return Checked{}, "chain", errors.New("a grant certificate is not a machine's")
	}
	dnsName := ""
	if want.Name != "" {
		dnsName = MachineDNS(want.Name, v.orgID)
	}
	// No issuer: root -> delegation -> leaf, the newest delegation v holds
	// (its delegate key, listed and unrevoked entry, end); with none held,
	// the chain check below refuses it (fail closed).
	var hostedUntil time.Time
	var chains [][]*x509.Certificate
	var iss *x509.Certificate
	var err error
	if issuer == nil && v.hosted != nil {
		var hc Checked
		if hc, *held, err = v.hosted.check(leaf, now); err != nil {
			if !now.Before(leaf.NotAfter) {
				return Checked{}, "expired", err
			}
			return Checked{}, "chain", err
		}
		if dnsName != "" {
			if err := leaf.VerifyHostname(dnsName); err != nil {
				return Checked{}, "chain", err
			}
		}
		hostedUntil = hc.Until
		su, err := v.stampOK(now)
		if err != nil {
			return Checked{}, "stamp", err
		}
		if su.Before(hostedUntil) {
			hostedUntil = su
		}
	} else if chains, err = v.verify(leaf, issuer, dnsName, now); err != nil {
		if !now.Before(leaf.NotAfter) {
			return Checked{}, "expired", err
		}
		return Checked{}, "chain", err
	}
	if want.Name != "" && leaf.Subject.CommonName != want.Name {
		return Checked{}, "name", fmt.Errorf("the certificate names %q, not %q", leaf.Subject.CommonName, want.Name)
	}
	groups := leaf.Subject.OrganizationalUnit
	if chains != nil {
		if iss, err = issuerOf(chains[0]); err != nil {
			return Checked{}, "chain", err
		}
		if !subset(groups, iss.Subject.OrganizationalUnit) {
			return Checked{}, "group", fmt.Errorf("groups %v are outside the issuer's policy %v", groups, iss.Subject.OrganizationalUnit)
		}
	}
	if want.Group != "" && !slices.Contains(groups, want.Group) {
		return Checked{}, "group", fmt.Errorf("%s is not in group %s", leaf.Subject.CommonName, want.Group)
	}
	for _, u := range leaf.URIs {
		if u.Scheme == "nfltr" && u.Host != Domain(v.orgID) {
			return Checked{}, "chain", fmt.Errorf("URI SAN %s is outside the organisation %s", u, v.orgID)
		}
	}
	var logged *orglog.Machine
	var cpUntil time.Time
	if !v.foreign { // another organisation's machine: its log is not this machine's to read (Foreign)
		var why string
		if logged, why, err = v.logAdmits(leaf); err != nil {
			return Checked{}, why, err
		}
		if cpUntil, err = v.fresh(now); err != nil {
			return Checked{}, "checkpoint", err
		}
	}
	person, app := PersonOf(leaf), AppOf(leaf)
	if logged != nil { // the log's word: name and groups agree, the person is the entry's
		person = logged.Person
	}
	if want.Users != nil && !slices.Contains(want.Users, person) {
		return Checked{}, "user", fmt.Errorf("%s: person %q is not admitted", leaf.Subject.CommonName, person)
	}
	if want.Apps != nil && !slices.Contains(want.Apps, app) {
		return Checked{}, "app", fmt.Errorf("%s: app %q is not admitted", leaf.Subject.CommonName, app)
	}
	if iss == nil { // the delegation's CRL and end, checked above; the issuers' CRLs here
		if err := v.clockOK(now); err != nil {
			return Checked{}, "clock", err
		}
		// A hosted renewal keeps the serial of the certificate it renews: a
		// person removed with the root's signature away is revoked by the
		// issuer's CRL, which members enforce, a lapsed one too (a
		// revocation does not lapse; the relay server's
		// spec/HostedIssuer/HostedRemove.tla peer-no-crl). Its freshness is
		// the hosted signer's stamp (stampOK above), not its NextUpdate: a
		// hosted member is admitted with the issuer off
		// (TestHostedMemberAdmittedWithNoIssuer) while the stamps come.
		for _, c := range v.crls {
			if c.revoked[leaf.SerialNumber.String()] {
				return Checked{}, "revoked", fmt.Errorf("%s is revoked by the organisation's issuer", leaf.Subject.CommonName)
			}
		}
		until := hostedUntil
		if !v.foreign && cpUntil.Before(until) {
			until = cpUntil
		}
		return Checked{Name: leaf.Subject.CommonName, Groups: slices.Clone(groups), MachineID: MachineID(leaf), Person: person, App: app, Serial: leaf.SerialNumber, Until: until}, "", nil
	}
	crl := v.crls[KeyFingerprint(iss.PublicKey)]
	if crl == nil {
		return Checked{}, "nocrl", errors.New("no CRL of the issuer: fail closed")
	}
	if err := v.clockOK(now); err != nil {
		return Checked{}, "clock", err
	}
	if !now.Before(crl.next) {
		return Checked{}, "lapsed", errors.New("the issuer's CRL lapsed: fail closed")
	}
	if crl.revoked[leaf.SerialNumber.String()] {
		return Checked{}, "revoked", fmt.Errorf("%s is revoked", leaf.Subject.CommonName)
	}
	until := crl.next
	if !v.foreign && cpUntil.Before(until) { // a session ends when the checkpoint lapses (MemberLog.tla Tick)
		until = cpUntil
	}
	for _, c := range chains[0] { // the leaf, its issuer, the root: a stolen issuer key signs a leaf past its own NotAfter (OrgHosted.tla DelegationBound)
		if c.NotAfter.Before(until) {
			until = c.NotAfter
		}
	}
	return Checked{Name: leaf.Subject.CommonName, Groups: slices.Clone(groups), MachineID: MachineID(leaf), Person: person, App: app, Serial: leaf.SerialNumber, Until: until}, "", nil
}

// clockOK fails a clock more than clockSkew before the newest list taken:
// set back, it would honour a lapsed list or certificate again (review
// S18). Callers hold mu.
func (v *Verifier) clockOK(now time.Time) error {
	if now.Add(clockSkew).Before(v.seen) {
		return fmt.Errorf("the clock (%s) is before the newest revocation list this machine took (%s): fail closed until it is set", now.UTC().Format(time.RFC3339), v.seen.UTC().Format(time.RFC3339))
	}
	return nil
}

// issuerOf is the issuer of chain's leaf: a leaf, not a CA, under an
// issuer under the root. An issuer's certificate presented as the leaf
// would be its own issuer, inside its own groups, under its own CRL
// (review S4).
func issuerOf(chain []*x509.Certificate) (*x509.Certificate, error) {
	if len(chain) != 3 || chain[0].IsCA {
		return nil, errors.New("not a leaf under an issuer of the organisation")
	}
	return chain[1], nil
}

// Issued checks a certificate an issuer answered: it chains (through
// issuer) to the root v trusts and is not expired at now. A machine takes
// no other answer: a relay can hand it none of its own.
func (v *Verifier) Issued(leaf, issuer *x509.Certificate, now time.Time) error {
	if isGrant(leaf) {
		return errors.New("a grant certificate is not a machine's")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	_, err := v.verify(leaf, issuer, "", now)
	return err
}

// Root is the root v trusts now.
func (v *Verifier) Root() *x509.Certificate {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.root
}
