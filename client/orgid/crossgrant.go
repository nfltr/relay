// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Cross-organisation grants (spec/crossgrant/CrossGrant.tla
// Open, spec/proverif/crossgrant.pv Admit, BIND:xg.*). A vendor's engineer
// stays in the vendor's organisation; the customer's root, or an approver the
// customer's log names for the service, signs an approval (GrantAct) that also
// names the vendor's organisation (VOrg: the genesis id of the vendor's member
// log, which pins the vendor's root), the vendor's person or group, a start,
// an end at most MaxCrossGrantLife after its signing, and that every session
// is recorded (RecSessions). The customer's issuer carries it in a grant
// certificate for the engineer's key, as for a member (grant.go): its CRL
// denies the serial. The serving machine checks the engineer's own chain with
// the vendor's verifier (Vendor): the vendor's log admits exactly the
// session's key, the vendor's CRL and checkpoint are fresh. The engineer is
// never a member of the customer's organisation: no rule applies to it.
//
// A direct cross-organisation grant (an approval naming the engineer's
// key, Key, as inside one organisation: direct.go) needs no issuer: the
// engineer's own key carries it (DirectCarrier), and the serving machine
// checks it as checkDirect does a member's (the key, the root's cap for
// the service, the root's or its approver's revoke, the customer's CRL as
// the fallback), with everything above (CrossGrant.tla Open, DeliverD).

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nfltr/relay/client/orggossip"
	"github.com/nfltr/relay/client/orglog"
)

// MaxCrossGrantLife bounds a cross-organisation grant's end after its
// signing: the member log checkpoint's life (orglog.MaxCheckpointLife), so
// a revocation the customer's issuer withholds ends with the grant
// (CrossGrant.tla CRevokeBound, mutant no-life-cap). Longer access is a
// new grant.
const MaxCrossGrantLife = 7 * 24 * time.Hour

// RecSessions is a cross-organisation approval's Rec: every session is
// recorded on the serving machine (client/agent refuses one whose record
// it cannot write).
const RecSessions = "sessions"

// Vendor is the verifier of the vendor organisation whose member log's
// genesis id is vorg, made from its root and recovery certificates on
// first use (the engineer's head exchange carries them). Its caller feeds
// it the vendor's log, checkpoint and CRLs (TakeLog, TakeCheckpoint,
// TakeCRL, TakeIssuerCRL). Its log pins it: CheckCrossGrant uses it only
// while that log's genesis is vorg and names its root (TakeLog).
func (v *Verifier) Vendor(vorg string, root, recovery *x509.Certificate) (*Verifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if vd := v.vendors[vorg]; vd != nil {
		return vd, nil
	}
	if v.log != nil && v.log.Org() == vorg {
		return nil, errors.New("org: an organisation is not its own vendor")
	}
	vd, err := NewVerifier(root, recovery, Fingerprint(root), Fingerprint(recovery))
	if err != nil {
		return nil, err
	}
	if v.vendors == nil {
		v.vendors = map[string]*Verifier{}
	}
	v.vendors[vorg] = vd
	return vd, nil
}

// logOrg is the genesis id of the log v holds, "" with none.
func (v *Verifier) logOrg() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return ""
	}
	return v.log.Org()
}

// CheckCrossGrant admits leaf (issued by vissuer, a vendor's issuer) to
// one of services on this machine (self) by g, the grant certificate
// issuer (the customer's) signed carrying the approval: CrossGrant.tla
// Open. until is the earliest of the grant's end, the customer's CRL's
// NextUpdate and the vendor's check's Until (its CRL, checkpoint and
// chain): the session's timer.
func (v *Verifier) CheckCrossGrant(g, issuer, leaf, vissuer *x509.Certificate, self Checked, services []string, now time.Time) (Grant, time.Time, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f := xgFacts{"ev": "open", "o": v.orgID, "svcs": append([]string{}, services...), "t": now.Unix(), "ok": false}
	gr, until, why, err := v.checkCross(g, issuer, leaf, vissuer, self, services, now, f)
	f["req"], f["why"], f["u"], f["ok"] = gr.Request, why, unix(until), err == nil
	xgTrace(f)
	return gr, until, err
}

// xgFacts is what one CheckCrossGrant saw, for its trace line
// (spec/crossgrant/TraceCrossGrant.tla).
type xgFacts map[string]any

func (v *Verifier) checkCross(g, issuer, leaf, vissuer *x509.Certificate, self Checked, services []string, now time.Time, f xgFacts) (Grant, time.Time, string, error) {
	gr, ok := GrantOf(g)
	if !ok {
		return gr, time.Time{}, "format", errors.New("not a grant certificate")
	}
	if v.log == nil {
		return gr, time.Time{}, "log", errors.New("this machine holds no member log of its organisation: no grant admitted")
	}
	var sa SignedAct
	var a GrantAct
	if gr.Approval == "" || json.Unmarshal([]byte(gr.Approval), &sa) != nil || json.Unmarshal(sa.Body, &a) != nil ||
		a.Act != GrantApproveAct || a.OrgID != v.orgID || a.ID != gr.Request || a.VOrg == "" {
		return gr, time.Time{}, "approval", errors.New("the grant carries no cross-organisation approval of this organisation")
	}
	gr.VOrg = a.VOrg
	f["vorg"], f["who"], f["svc"], f["at"], f["nb"], f["until"] = a.VOrg, a.Who, a.Service, unix(a.At), unix(a.NB), unix(a.Until)
	f["ap"] = append([]string{}, v.log.State().ApproversOf(a.Service, a.Where)...)
	by, key, err := v.crossSigner(sa, a) // BIND:xg.signer, BIND:xg.notissuer
	f["by"] = by
	if err != nil {
		return gr, time.Time{}, "signer", err
	}
	vd := v.vendors[a.VOrg]
	if vd == nil || vd.logOrg() != a.VOrg { // BIND:xg.vorg
		v.want(a.VOrg, a.Until)
		return gr, time.Time{}, "vorg", fmt.Errorf("%w: this machine holds no member log of organisation %s, the grant's", orggossip.ErrVendorUnheld, a.VOrg)
	}
	id, err := vd.Check(leaf, vissuer, Peer{}, now) // BIND:xg.vmember: the vendor's log admits this key; its CRL, checkpoint
	if err != nil {
		v.want(a.VOrg, a.Until)
		return gr, time.Time{}, "vendor", fmt.Errorf("%w: the vendor's organisation does not admit %s: %v", orggossip.ErrVendorUnheld, leaf.Subject.CommonName, err)
	}
	f["korg"], f["person"], f["groups"] = vd.logOrg(), id.Person, append([]string{}, id.Groups...)
	f["vnext"], f["vrev"], f["vcp"] = vd.heldFor(leaf, vissuer)
	switch {
	case !bytes.Equal(g.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo):
		return gr, time.Time{}, "who", errors.New("the grant is another key's")
	case a.Who != KindPerson+":"+id.Person && !(len(a.Who) > len(KindGroup)+1 && a.Who[:len(KindGroup)+1] == KindGroup+":" && slices.Contains(id.Groups, a.Who[len(KindGroup)+1:])): // BIND:xg.who
		return gr, time.Time{}, "who", fmt.Errorf("the grant is %s's, not %s's (groups %v) of the vendor's organisation", a.Who, id.Person, id.Groups)
	case !slices.Contains(services, a.Service) || !matches(a.Where, self): // BIND:xg.svc
		return gr, time.Time{}, "service", fmt.Errorf("the grant is for %s/%s, not %s", a.Where, a.Service, self.Name)
	case a.At.IsZero() || a.NB.Before(a.At) || a.Until.Sub(a.At) > MaxCrossGrantLife: // BIND:xg.window
		return gr, time.Time{}, "life", fmt.Errorf("the grant's window %s to %s, signed %s, is not within %s of its signing", a.NB.UTC().Format(time.RFC3339), a.Until.UTC().Format(time.RFC3339), a.At.UTC().Format(time.RFC3339), MaxCrossGrantLife)
	case now.Before(a.NB):
		return gr, time.Time{}, "early", fmt.Errorf("the grant starts at %s", a.NB.UTC().Format(time.RFC3339))
	case !now.Before(a.Until) || !now.Before(g.NotAfter):
		return gr, time.Time{}, "expired", fmt.Errorf("the grant ended at %s", minTime(a.Until, g.NotAfter).UTC().Format(time.RFC3339))
	case a.Rec != RecSessions: // BIND:xg.rec
		return gr, time.Time{}, "rec", errors.New("the grant does not require every session recorded")
	}
	if who, err := requestOf(sa, a, leaf); err != nil {
		return gr, time.Time{}, "request", err
	} else if who == "" && a.Who != KindPerson+":"+id.Person || who != "" && who != a.Who {
		return gr, time.Time{}, "who", fmt.Errorf("the approval names %s, not the Who its request asked for", a.Who)
	}
	var next time.Time
	var why string
	if a.Key != "" { // a direct grant: no issuer in the path (direct.go)
		next, why, err = v.checkDirect(g, gr, a, key, issuer, leaf, now)
	} else {
		next, why, err = v.checkCarrier(g, gr, a, issuer, now)
	}
	f["cnext"], f["crev"], f["direct"] = unix(next), why == "revoked", a.Key != ""
	if a.Key != "" { // what the direct check saw, for the trace (TraceCrossGrant.tla)
		lk, _ := orglog.KeyID(leaf.PublicKey)
		capOf := v.log.State().ApproverCaps[orglog.Place{Service: a.Service, Place: a.Where}]
		f["dkey"], f["dcap"] = a.Key == lk, capOf <= 0 || a.Until.Sub(a.NB) <= capOf
		f["drev"] = v.grantRevs[a.ID][rootRevoker] || key != "" && v.grantRevs[a.ID][key]
	}
	if err != nil {
		return gr, time.Time{}, why, err
	}
	gr.By = by
	gr.VID, _ = OrgIDOfRoot(vd.Root())
	gr.Until = minTime(a.Until, g.NotAfter)
	return gr, minTime(gr.Until, minTime(next, id.Until)), "", nil
}

// want marks vorg as named by a grant this machine's root or approver
// signed, until until. Callers hold mu.
func (v *Verifier) want(vorg string, until time.Time) {
	if v.wanted == nil {
		v.wanted = map[string]time.Time{}
	}
	if until.After(v.wanted[vorg]) {
		v.wanted[vorg] = until
	}
}

// TakeVendor takes organisation org's root, recovery, log, checkpoint and
// CRLs from a client's head exchange (orggossip.ServeVendor; peer, the
// client's Gossip, carries the checkpoint and CRL of issuers) into its
// Vendor verifier: only for an org a grant this machine's root or an
// approver signed names (CheckCrossGrant), not yet ended at now, and
// only when the log's genesis is org and names that root. Newer
// statements are taken, older ones ignored.
func (v *Verifier) TakeVendor(org string, peer orggossip.Gossip, p orggossip.VendorProof, now time.Time) error {
	v.mu.Lock()
	until := v.wanted[org]
	v.mu.Unlock()
	if !now.Before(until) {
		return fmt.Errorf("org: no grant this machine holds names organisation %s", org)
	}
	root, err := x509.ParseCertificate(p.Root)
	if err != nil {
		return fmt.Errorf("org: organisation %s's root: %w", org, err)
	}
	rec, err := x509.ParseCertificate(p.Recovery)
	if err != nil {
		return fmt.Errorf("org: organisation %s's recovery: %w", org, err)
	}
	vd, err := v.Vendor(org, root, rec)
	if err != nil {
		return err
	}
	_, lerr := vd.TakeLog(p.Entries)
	if vd.logOrg() != org {
		v.mu.Lock()
		delete(v.vendors, org) // pins nothing: the next proof starts again
		v.mu.Unlock()
		return fmt.Errorf("org: the client's member log is not organisation %s's under its root: %v", org, lerr)
	}
	if peer.Issuers != nil {
		_ = vd.TakeIssuerCRL(peer.Issuers) // an older one is refused, the held one stays
	}
	if peer.Checkpoint != nil {
		_, _ = vd.TakeCheckpoint(peer.Checkpoint, now)
	}
	if iss, err := x509.ParseCertificate(p.Issuer); err == nil && p.CRL != nil {
		_ = vd.TakeCRL(p.CRL, iss, now)
	}
	return nil
}

// VendorProof is this machine's organisation as a serving machine of
// another checks it (orggossip.VendorProver): its root, recovery, issuer,
// that issuer's CRL and its log's entries (oldest first, within the
// head exchange's frame).
func (m *Identity) VendorProof() orggossip.VendorProof {
	m.ver.mu.Lock()
	root, rec := m.ver.root.Raw, m.ver.recovery.Raw
	m.ver.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	p := orggossip.VendorProof{Root: root, Recovery: rec, CRL: m.crl}
	if m.cert != nil && len(m.cert.Certificate) > 1 {
		p.Issuer = m.cert.Certificate[1]
	}
	p.Entries = m.ver.GossipLines("", 0)
	return p
}

// TakeVendor is Verifier.TakeVendor at the wall clock
// (orggossip.VendorTaker).
func (m *Identity) TakeVendor(org string, peer orggossip.Gossip, p orggossip.VendorProof) error {
	return m.ver.TakeVendor(org, peer, p, time.Now())
}

// unix is t in Unix seconds, 0 for the zero time (a trace line's: TLC's
// integers are 32 bits).
func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// heldFor is what v holds for leaf of issuer: its issuer's CRL's
// NextUpdate and whether it lists leaf, and until when its checkpoint is
// fresh (zero: none); for the trace line.
func (v *Verifier) heldFor(leaf, issuer *x509.Certificate) (next int64, rev bool, cp int64) {
	v.mu.Lock()
	if crl := v.crls[KeyFingerprint(issuer.PublicKey)]; crl != nil {
		next, rev = unix(crl.next), crl.revoked[leaf.SerialNumber.String()]
	}
	v.mu.Unlock()
	if _, until, ok := v.CheckpointTime(); ok {
		cp = unix(until)
	}
	return next, rev, cp
}

// crossSigner is who signed a cross-organisation approval: the customer's
// root (an act with no machine certificate), or a machine key the
// customer's log binds to a person its root named to approve the service
// at the place. Neither issuer's key is either (crossgrant.pv
// grant-issuer); key is the signer's member-log key ("" for the root).
// Callers hold mu.
func (v *Verifier) crossSigner(sa SignedAct, a GrantAct) (by, key string, err error) {
	if len(sa.Cert) == 0 {
		if !RootSigned(v.root, append([]byte(GrantActPrefix), sa.Body...), sa.Sig) {
			return "", "", errors.New("the approval is not signed by the organisation's root")
		}
		return "root", "", nil
	}
	person, key, err := v.approver(sa)
	if err != nil {
		return "", "", err
	}
	if !slices.Contains(v.log.State().ApproversOf(a.Service, a.Where), person) {
		return "", "", fmt.Errorf("%s is not an approver the root named for %s/%s", person, a.Where, a.Service)
	}
	return person, key, nil
}

// HeldVendors are the vendor organisations this machine holds
// (TakeVendor) that a grant it took names until after now: each one's
// organisation id (its root's, the relay's mailbox name) by its genesis
// id. The serving machine follows their CRL mailboxes
// (org/orgenrol), so a vendor's removal ends a held session in seconds.
func (v *Verifier) HeldVendors(now time.Time) map[string]string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string]string{}
	for vorg, vd := range v.vendors {
		if !now.Before(v.wanted[vorg]) {
			continue
		}
		if id, err := OrgIDOfRoot(vd.Root()); err == nil {
			out[vorg] = id
		}
	}
	return out
}

// TakeVendorCRL takes a CRL the issuer of vendor organisation vorg signed
// (its CRL mailbox): a key it lists is refused at the next check of its
// sessions (CrossGrant.tla VRemoveCrlBound).
func (v *Verifier) TakeVendorCRL(vorg string, crl []byte, issuer *x509.Certificate, now time.Time) error {
	v.mu.Lock()
	vd := v.vendors[vorg]
	v.mu.Unlock()
	if vd == nil {
		return fmt.Errorf("org: this machine holds no organisation %s", vorg)
	}
	return vd.TakeCRL(crl, issuer, now)
}
