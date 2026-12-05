// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The hosted issuer's delegation, the peer's side (the relay server's
// spec/HostedIssuer/HostedIssuer.tla Accepted, Newer, PeerTake,
// PeerRestart, the peer's checks of a hosted certificate). The root signs
// a version: the member entries (salted hashes, EntryHash), the CRL (the
// same hashes), the rules, the delegate's key, the re-date key, an end
// (DelegationLife) and a horizon (HorizonLife). A re-date key extends the
// end of a root version, its content unchanged, never past its horizon.
// A peer holds the newest version it took (persisted before use, so a
// restart does not forget it) and checks a hosted certificate against
// that version only: its entry listed and not revoked, signed by that
// version's delegate key, inside its end. Prior art: TUF's timestamp role
// and root expiry, RFC 9345 delegated credentials.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// DelegationPrefix is what the root's signature of a delegation covers
// before the body.
const DelegationPrefix = "nfltr-org-delegation-v1\x00"

// The re-date key's signature (RedateMessage) and an entry (EntryHash)
// start with these.
const (
	redatePrefix = "nfltr-org-redate-v1\x00"
	entryPrefix  = "nfltr-org-entry-v1\x00"
)

// DelegationLife bounds a version's end after the root's signature (and a
// re-date's after its own); HorizonLife its horizon; HostedCertLife a
// hosted certificate's life.
const (
	DelegationLife = 7 * 24 * time.Hour
	HorizonLife    = 30 * 24 * time.Hour
	HostedCertLife = 24 * time.Hour
)

// SaltLen is an entry's salt length (128 bits).
const SaltLen = 16

// maxEntries bounds a version's entries and CRL each.
const maxEntries = 100000

// saltURIPath is a hosted certificate's URI SAN path carrying its entry's
// salt (base64url): nfltr://<org id>.internal/salt/<salt>.
const saltURIPath = "/salt/"

// ErrDelegation is a version, re-date or hosted certificate a peer refuses.
var ErrDelegation = errors.New("hosted delegation refused")

// Delegation is one root version (HostedIssuer.tla's version record).
type Delegation struct {
	OrgID    string        `json:"org_id"`
	Number   int64         `json:"number"` // the root's count: higher is newer
	SignedAt time.Time     `json:"signed_at"`
	End      time.Time     `json:"end"`
	Horizon  time.Time     `json:"horizon"`
	Entries  [][]byte      `json:"entries"` // EntryHash of every member the hosted signer may renew
	CRL      [][]byte      `json:"crl"`     // EntryHash of every revoked entry
	Policy   *SignedPolicy `json:"policy,omitempty"`
	Delegate []byte        `json:"delegate"` // the hosted signer's Ed25519 key
	Redate   []byte        `json:"redate"`   // the re-date key (PKIX DER)
}

// Redating is a re-date of a root version: its new end, signed by that
// version's re-date key over RedateMessage of the root-signed body and
// End.
type Redating struct {
	End time.Time `json:"end"`
	Sig []byte    `json:"sig"`
}

// SignedDelegation is a root version as signed (Body, the root's Sig) and
// at most one re-date of it.
type SignedDelegation struct {
	Body   []byte    `json:"body"`
	Sig    []byte    `json:"sig"`
	Redate *Redating `json:"redate,omitempty"`
}

// EntryHash is a member entry: SHA-256 over a fixed prefix and the
// length-prefixed salt, name, Ed25519 key and sorted groups.
func EntryHash(salt []byte, name string, pub ed25519.PublicKey, groups []string) []byte {
	h := sha256.New()
	h.Write([]byte(entryPrefix))
	field := func(b []byte) {
		_ = binary.Write(h, binary.BigEndian, uint32(len(b))) // #nosec G115 -- a salt, name, key or group: far below 4 GiB
		h.Write(b)
	}
	field(salt)
	field([]byte(name))
	field(pub)
	g := slices.Clone(groups)
	slices.Sort(g)
	_ = binary.Write(h, binary.BigEndian, uint32(len(g))) // #nosec G115 -- a certificate's groups: far below 4 G
	for _, x := range g {
		field([]byte(x))
	}
	return h.Sum(nil)
}

// RedateMessage is what a re-date key signs to extend body to end.
func RedateMessage(body []byte, end time.Time) []byte {
	sum := sha256.Sum256(body)
	return append(append([]byte(redatePrefix), sum[:]...), end.UTC().Format(time.RFC3339Nano)...)
}

// SaltURI is the URI SAN path and value carrying salt in a hosted
// certificate (its host is Domain of the organisation).
func SaltURI(salt []byte) string { return saltURIPath + base64.RawURLEncoding.EncodeToString(salt) }

// Valid reports why d is not a version a root may sign, nil when it is.
func (d Delegation) Valid() error {
	switch {
	case d.OrgID == "" || d.Number < 1:
		return fmt.Errorf("%w: it names no organisation or number", ErrDelegation)
	case !d.SignedAt.Before(d.End) || d.End.After(d.SignedAt.Add(DelegationLife)):
		return fmt.Errorf("%w: its end is not within %v of its signature", ErrDelegation, DelegationLife)
	case d.Horizon.Before(d.End) || d.Horizon.After(d.SignedAt.Add(HorizonLife)):
		return fmt.Errorf("%w: its horizon is not between its end and %v after its signature", ErrDelegation, HorizonLife)
	case len(d.Entries) > maxEntries || len(d.CRL) > maxEntries:
		return fmt.Errorf("%w: more than %d entries", ErrDelegation, maxEntries)
	case len(d.Delegate) != ed25519.PublicKeySize:
		return fmt.Errorf("%w: its delegate key is not Ed25519", ErrDelegation)
	}
	for _, e := range append(slices.Clone(d.Entries), d.CRL...) {
		if len(e) != sha256.Size {
			return fmt.Errorf("%w: an entry is not a SHA-256", ErrDelegation)
		}
	}
	if _, err := x509.ParsePKIXPublicKey(d.Redate); err != nil {
		return fmt.Errorf("%w: its re-date key: %v", ErrDelegation, err)
	}
	return nil
}

// HeldDelegation is a version a peer accepted: the root's content and the
// end in force (the root's, or its re-date's).
type HeldDelegation struct {
	Delegation
	Until  time.Time
	signed SignedDelegation
}

// newer reports whether h is newer than old (HostedIssuer.tla Newer): a
// higher root number, or the same root version ending later.
func (h HeldDelegation) newer(old *HeldDelegation) bool {
	if old == nil || h.Number > old.Number {
		return true
	}
	return h.Number == old.Number && bytes.Equal(h.signed.Body, old.signed.Body) && h.Until.After(old.Until)
}

// VerifyDelegation is the version sd carries when root signed its body,
// of organisation orgID, valid, its rules the root's, and its re-date (if
// any) signed by that version's re-date key, extending it, and ending by
// its horizon (HostedIssuer.tla Accepted). It checks no clock: a peer
// takes an ended version too (it only refuses more).
func VerifyDelegation(sd SignedDelegation, root *x509.Certificate, orgID string) (HeldDelegation, error) {
	if !RootSigned(root, append([]byte(DelegationPrefix), sd.Body...), sd.Sig) {
		return HeldDelegation{}, fmt.Errorf("%w: not the organisation root's signature", ErrDelegation)
	}
	var d Delegation
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		return HeldDelegation{}, fmt.Errorf("%w: %v", ErrDelegation, err)
	}
	if d.OrgID != orgID {
		return HeldDelegation{}, fmt.Errorf("%w: it is organisation %q's, not %q's", ErrDelegation, d.OrgID, orgID)
	}
	if err := d.Valid(); err != nil {
		return HeldDelegation{}, err
	}
	if d.Policy != nil {
		if _, err := VerifyPolicy(*d.Policy, root, orgID); err != nil {
			return HeldDelegation{}, fmt.Errorf("%w: %v", ErrDelegation, err)
		}
	}
	h := HeldDelegation{Delegation: d, Until: d.End, signed: sd}
	if r := sd.Redate; r != nil {
		pub, _ := x509.ParsePKIXPublicKey(d.Redate)
		switch {
		case !keySigned(pub, RedateMessage(sd.Body, r.End), r.Sig):
			return HeldDelegation{}, fmt.Errorf("%w: the re-date is not signed by the version's re-date key", ErrDelegation)
		case !r.End.After(d.End):
			return HeldDelegation{}, fmt.Errorf("%w: the re-date does not extend the version", ErrDelegation)
		case r.End.After(d.Horizon):
			return HeldDelegation{}, fmt.Errorf("%w: the re-date ends past the version's horizon %s", ErrDelegation, d.Horizon.UTC().Format(time.RFC3339))
		}
		h.Until = r.End
	}
	return h, nil
}

// keySigned reports whether sig is pub's signature of msg (ECDSA over its
// SHA-256, Ed25519 over the message).
func keySigned(pub crypto.PublicKey, msg, sig []byte) bool {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(pub, sum[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(pub, msg, sig)
	}
	return false
}

// HostedVerifier is a peer's check of hosted certificates: the newest
// version it took, persisted in a file.
type HostedVerifier struct {
	mu    sync.Mutex
	root  *x509.Certificate
	orgID string
	path  string
	held  *HeldDelegation
}

// NewHostedVerifier is the verifier of organisation root, holding the
// version persisted at path (none when the file does not exist).
func NewHostedVerifier(root *x509.Certificate, path string) (*HostedVerifier, error) {
	orgID, err := OrgIDOfRoot(root)
	if err != nil {
		return nil, err
	}
	v := &HostedVerifier{root: root, orgID: orgID, path: path}
	b, err := os.ReadFile(path) // #nosec G304 -- the caller's own state file
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	var sd SignedDelegation
	if err := json.Unmarshal(b, &sd); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrDelegation, path, err)
	}
	h, err := VerifyDelegation(sd, root, orgID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	v.held = &h
	return v, nil
}

// Take takes sd when it verifies and is newer than the version held
// (HostedIssuer.tla PeerTake, Newer): written to the file before use. It
// reports whether it took it; an older or equal one is not an error.
func (v *HostedVerifier) Take(sd SignedDelegation) (bool, error) {
	h, err := VerifyDelegation(sd, v.root, v.orgID)
	if err != nil {
		return false, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !h.newer(v.held) {
		return false, nil
	}
	b, err := json.Marshal(sd)
	if err != nil {
		return false, err
	}
	if err := writeFile(v.path, b); err != nil {
		return false, err
	}
	v.held = &h // only after the write
	return true, nil
}

// Held is the version held, nil for none.
func (v *HostedVerifier) Held() *HeldDelegation {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.held == nil {
		return nil
	}
	h := *v.held
	return &h
}

// Policy is the rules of the version held: the root's, never a stamp's
// (HostedIssuer.tla OnlyRootGrants). Nil for none.
func (v *HostedVerifier) Policy() (*Policy, error) {
	h := v.Held()
	if h == nil || h.Delegation.Policy == nil {
		return nil, nil
	}
	p, err := VerifyPolicy(*h.Delegation.Policy, v.root, v.orgID)
	return &p, err
}

// Check is the peer's check of a hosted certificate at now against the
// version held (HostedIssuer.tla Admitted): signed by that version's
// delegate key, its entry (recomputed from its salt, name, key and
// groups) listed and not revoked, inside the certificate's and the
// version's life. Until is the earlier of the two ends.
func (v *HostedVerifier) Check(leaf *x509.Certificate, now time.Time) (Checked, error) {
	h := v.Held() // the newest version taken, not the certificate's (Fable #1)
	if h == nil {
		return Checked{}, fmt.Errorf("%w: no delegation held", ErrDelegation)
	}
	if !now.Before(h.Until) {
		return Checked{}, fmt.Errorf("%w: the delegation ended at %s", ErrDelegation, h.Until.UTC().Format(time.RFC3339))
	}
	if leaf.SignatureAlgorithm != x509.PureEd25519 || !ed25519.Verify(h.Delegate, leaf.RawTBSCertificate, leaf.Signature) { // that version's key (Fable #3)
		return Checked{}, fmt.Errorf("%w: not signed by the delegate key of version %d", ErrDelegation, h.Number)
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return Checked{}, fmt.Errorf("%w: the certificate is not valid at %s", ErrDelegation, now.UTC().Format(time.RFC3339))
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	salt, err := base64.RawURLEncoding.DecodeString(uriID(leaf, saltURIPath))
	if !ok || err != nil || len(salt) != SaltLen || !v.inOrg(leaf) {
		return Checked{}, fmt.Errorf("%w: not a hosted certificate of %s", ErrDelegation, v.orgID)
	}
	e := EntryHash(salt, leaf.Subject.CommonName, pub, leaf.Subject.OrganizationalUnit)
	has := func(l [][]byte) bool { return slices.ContainsFunc(l, func(x []byte) bool { return bytes.Equal(x, e) }) }
	if !has(h.Entries) {
		return Checked{}, fmt.Errorf("%w: %q with this key and groups is not a member in version %d", ErrDelegation, leaf.Subject.CommonName, h.Number)
	}
	if has(h.CRL) {
		return Checked{}, fmt.Errorf("%w: %q is revoked in version %d", ErrDelegation, leaf.Subject.CommonName, h.Number)
	}
	return Checked{Name: leaf.Subject.CommonName, Groups: slices.Clone(leaf.Subject.OrganizationalUnit), MachineID: MachineID(leaf),
		Person: PersonOf(leaf), App: AppOf(leaf), Serial: leaf.SerialNumber, Until: minTime(leaf.NotAfter, h.Until)}, nil
}

// inOrg reports whether every nfltr URI SAN of leaf names this
// organisation's domain.
func (v *HostedVerifier) inOrg(leaf *x509.Certificate) bool {
	return !slices.ContainsFunc(leaf.URIs, func(u *url.URL) bool { return u.Scheme == "nfltr" && u.Host != Domain(v.orgID) })
}

// HostedRenew is the hosted signer's renewal of cur, a member's hosted
// certificate, under the version h it holds (HostedIssuer.tla Renew,
// HostedOnlyExtends): pub must be cur's key (no rekey: Fable #9), its
// entry listed and not revoked, and the new certificate ends
// HostedCertLife on, by h's end. delegate is h's delegate key.
func HostedRenew(delegate ed25519.PrivateKey, h HeldDelegation, cur *x509.Certificate, pub ed25519.PublicKey, now time.Time) ([]byte, error) {
	old, ok := cur.PublicKey.(ed25519.PublicKey)
	if !ok || !old.Equal(pub) {
		return nil, fmt.Errorf("%w: a hosted renewal keeps the key; a new key waits for the root's machine", ErrDelegation)
	}
	if !bytes.Equal(delegate.Public().(ed25519.PublicKey), h.Delegate) {
		return nil, fmt.Errorf("%w: this delegate key is not version %d's", ErrDelegation, h.Number)
	}
	salt, err := base64.RawURLEncoding.DecodeString(uriID(cur, saltURIPath))
	if err != nil || len(salt) != SaltLen {
		return nil, fmt.Errorf("%w: %q carries no entry salt", ErrDelegation, cur.Subject.CommonName)
	}
	e := EntryHash(salt, cur.Subject.CommonName, old, cur.Subject.OrganizationalUnit) // cur's entry: listed, unrevoked
	has := func(l [][]byte) bool { return slices.ContainsFunc(l, func(x []byte) bool { return bytes.Equal(x, e) }) }
	if !has(h.Entries) || has(h.CRL) {
		return nil, fmt.Errorf("%w: %q is not a listed, unrevoked member of version %d", ErrDelegation, cur.Subject.CommonName, h.Number)
	}
	if !now.Before(h.Until) { // DelegationEnds: past the end, nothing
		return nil, fmt.Errorf("%w: the delegation ended", ErrDelegation)
	}
	return IssueHosted(delegate, h.OrgID, cur.Subject.CommonName, cur.Subject.OrganizationalUnit, pub, salt, cur.URIs, now, h.Until)
}

// IssueHosted is a hosted certificate of organisation orgID for name,
// groups and pub carrying salt (and uris, the member's other URI SANs),
// signed by delegate, from now for HostedCertLife, ending by until.
func IssueHosted(delegate ed25519.PrivateKey, orgID, name string, groups []string, pub ed25519.PublicKey, salt []byte, uris []*url.URL, now, until time.Time) ([]byte, error) {
	end := now.Add(HostedCertLife)
	if until.Before(end) {
		end = until
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	us := slices.DeleteFunc(slices.Clone(uris), func(u *url.URL) bool { return strings.HasPrefix(u.Path, saltURIPath) })
	us = append(us, &url.URL{Scheme: "nfltr", Host: Domain(orgID), Path: SaltURI(salt)})
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: name, OrganizationalUnit: slices.Clone(groups)},
		NotBefore: now.Add(-time.Minute), NotAfter: end, URIs: us, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "nfltr hosted signer"}}
	return x509.CreateCertificate(rand.Reader, tmpl, parent, pub, delegate)
}
