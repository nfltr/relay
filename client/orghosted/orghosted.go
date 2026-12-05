// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orghosted is the check of the hosted issuer's delegation (the
// relay server's spec/HostedIssuer/HostedIssuer.tla Accepted, Newer,
// PeerTake, PeerRestart, the peer's checks of a hosted certificate) and
// the hosted signer's wire: what a peer and the hosted signer on the relay
// host both run. It signs nothing and decides no membership: the root
// signs a version (relay org/orgpki SignDelegation), the hosted signer
// renews under it (the relay server), a peer admits by it (orgid). It is
// standard library only, so the relay links it.
//
// The root signs a version: the member entries (salted hashes, EntryHash,
// of a member's name, key, groups and its machine, person and app names),
// the CRL (the same hashes), the rules, the delegate's key, the re-date
// key, an end (DelegationLife) and a horizon (HorizonLife). A re-date key
// extends the end of a root version, its content unchanged, never past its
// horizon. A peer holds the newest version it took (persisted before use,
// so a restart does not forget it) and checks a hosted certificate
// against that version only: its entry listed and not revoked, signed by
// that version's delegate key, inside its end. Prior art: TUF's timestamp
// role and root expiry, RFC 9345 delegated credentials.
package orghosted

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// DelegationPrefix is what the root's signature of a delegation covers
// before the body.
const DelegationPrefix = "nfltr-org-delegation-v1\x00"

// The re-date key's signature (RedateMessage) and an entry (EntryHash)
// start with these. v2: the entry pins the machine, person and app names.
const (
	redatePrefix = "nfltr-org-redate-v1\x00"
	entryPrefix  = "nfltr-org-entry-v2\x00"
)

// DelegationLife bounds a version's end after the root's signature (and a
// re-date's after its own); HorizonLife its horizon; CertLife a hosted
// certificate's life.
const (
	DelegationLife = 7 * 24 * time.Hour
	HorizonLife    = 30 * 24 * time.Hour
	CertLife       = 24 * time.Hour
)

// SaltLen is an entry's salt length (128 bits).
const SaltLen = 16

// maxEntries bounds a version's entries and CRL each.
const maxEntries = 100000

// The URI SAN paths of an organisation's certificates
// (nfltr://<org id>.internal/<path><value>): a hosted certificate's entry
// salt (base64url), a machine's A2A id, a device's app.
const (
	SaltURIPath    = "/salt/"
	MachineURIPath = "/machine/"
	AppURIPath     = "/app/"
)

// ErrDelegation is a version, re-date or hosted certificate refused.
var ErrDelegation = errors.New("hosted delegation refused")

// Delegation is one root version (HostedIssuer.tla's version record).
// Policy is the root's signed rules (relay orgid.SignedPolicy, JSON),
// which a peer checks itself (orgid); the root's signature of the body
// covers it.
type Delegation struct {
	OrgID    string          `json:"org_id"`
	Number   int64           `json:"number"` // the root's count: higher is newer
	SignedAt time.Time       `json:"signed_at"`
	End      time.Time       `json:"end"`
	Horizon  time.Time       `json:"horizon"`
	Entries  [][]byte        `json:"entries"` // EntryHash of every member the hosted signer may renew
	CRL      [][]byte        `json:"crl"`     // EntryHash of every revoked entry
	Policy   json.RawMessage `json:"policy,omitempty"`
	Delegate []byte          `json:"delegate"` // the hosted signer's Ed25519 key
	Redate   []byte          `json:"redate"`   // the re-date key (PKIX DER)
	// Resume is the EntryHash of every member whose suspend at the hosted
	// signer this version lifts (HostedIssuer.tla Resume: only the root
	// lifts a suspend). A peer ignores it.
	Resume [][]byte `json:"resume,omitempty"`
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

// Names are a member's names its entry pins besides its name: the
// machine's A2A id, the person and the app (each "" for none).
type Names struct {
	Machine, Person, App string
}

// NamesOf are the names leaf carries (its one machine and app URI SANs,
// its one rfc822Name SAN).
func NamesOf(leaf *x509.Certificate) Names {
	n := Names{Machine: URIValue(leaf, MachineURIPath), App: URIValue(leaf, AppURIPath)}
	if len(leaf.EmailAddresses) == 1 {
		n.Person = leaf.EmailAddresses[0]
	}
	return n
}

// URIValue is the value after path of c's one nfltr URI SAN with that
// path, or "" (none, or more than one).
func URIValue(c *x509.Certificate, path string) string {
	id := ""
	for _, u := range c.URIs {
		if v, ok := strings.CutPrefix(u.Path, path); ok && u.Scheme == "nfltr" {
			if id != "" {
				return ""
			}
			id = v
		}
	}
	return id
}

// EntryHash is a member entry: SHA-256 over a fixed prefix and the
// length-prefixed salt, name, Ed25519 key, sorted groups, machine id,
// person and app. A certificate with other names is another entry: the
// hosted signer cannot mint a listed key a person or app the root did not
// give it (HostedIssuer.tla entry-no-names, renew-copies-names).
func EntryHash(salt []byte, name string, pub ed25519.PublicKey, groups []string, n Names) []byte {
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
	field([]byte(n.Machine))
	field([]byte(n.Person))
	field([]byte(n.App))
	return h.Sum(nil)
}

// LeafEntry is leaf's entry (EntryHash of its salt, name, key, groups and
// names) when it carries an entry salt and an Ed25519 key.
func LeafEntry(leaf *x509.Certificate) ([]byte, error) {
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	salt, err := base64.RawURLEncoding.DecodeString(URIValue(leaf, SaltURIPath))
	if !ok || err != nil || len(salt) != SaltLen {
		return nil, fmt.Errorf("%w: %q carries no entry salt or no Ed25519 key", ErrDelegation, leaf.Subject.CommonName)
	}
	return EntryHash(salt, leaf.Subject.CommonName, pub, leaf.Subject.OrganizationalUnit, NamesOf(leaf)), nil
}

// RedateMessage is what a re-date key signs to extend body to end.
func RedateMessage(body []byte, end time.Time) []byte {
	sum := sha256.Sum256(body)
	return append(append([]byte(redatePrefix), sum[:]...), end.UTC().Format(time.RFC3339Nano)...)
}

// SaltURI is the URI SAN path and value carrying salt in a hosted
// certificate (its host is the organisation's domain).
func SaltURI(salt []byte) string { return SaltURIPath + base64.RawURLEncoding.EncodeToString(salt) }

// Domain is the DNS subtree an organisation's names live in.
func Domain(orgID string) string { return orgID + ".internal" }

// Valid reports why d is not a version a root may sign, nil when it is.
func (d Delegation) Valid() error {
	switch {
	case d.OrgID == "" || d.Number < 1:
		return fmt.Errorf("%w: it names no organisation or number", ErrDelegation)
	case !d.SignedAt.Before(d.End) || d.End.After(d.SignedAt.Add(DelegationLife)):
		return fmt.Errorf("%w: its end is not within %v of its signature", ErrDelegation, DelegationLife)
	case d.Horizon.Before(d.End) || d.Horizon.After(d.SignedAt.Add(HorizonLife)):
		return fmt.Errorf("%w: its horizon is not between its end and %v after its signature", ErrDelegation, HorizonLife)
	case len(d.Entries) > maxEntries || len(d.CRL) > maxEntries || len(d.Resume) > maxEntries:
		return fmt.Errorf("%w: more than %d entries", ErrDelegation, maxEntries)
	case len(d.Delegate) != ed25519.PublicKeySize:
		return fmt.Errorf("%w: its delegate key is not Ed25519", ErrDelegation)
	}
	for _, e := range slices.Concat(d.Entries, d.CRL, d.Resume) {
		if len(e) != sha256.Size {
			return fmt.Errorf("%w: an entry is not a SHA-256", ErrDelegation)
		}
	}
	if _, err := x509.ParsePKIXPublicKey(d.Redate); err != nil {
		return fmt.Errorf("%w: its re-date key: %v", ErrDelegation, err)
	}
	return nil
}

// Held is a version accepted: the root's content and the end in force
// (the root's, or its re-date's).
type Held struct {
	Delegation
	Until  time.Time
	signed SignedDelegation
}

// Lists reports whether entry e is listed and not revoked in h.
func (h Held) Lists(e []byte) bool {
	has := func(l [][]byte) bool { return slices.ContainsFunc(l, func(x []byte) bool { return bytes.Equal(x, e) }) }
	return has(h.Entries) && !has(h.CRL)
}

// newer reports whether h is newer than old (HostedIssuer.tla Newer): a
// higher root number, or the same root version ending later.
func (h Held) newer(old *Held) bool {
	if old == nil || h.Number > old.Number {
		return true
	}
	return h.Number == old.Number && bytes.Equal(h.signed.Body, old.signed.Body) && h.Until.After(old.Until)
}

// Verify is the version sd carries when root signed its body, of
// organisation orgID, valid, and its re-date (if any) signed by that
// version's re-date key, extending it, and ending by its horizon
// (HostedIssuer.tla Accepted). It checks no clock: a version that ended
// is taken too (it only refuses more).
func Verify(sd SignedDelegation, root *x509.Certificate, orgID string) (Held, error) {
	if !KeySigned(root.PublicKey, append([]byte(DelegationPrefix), sd.Body...), sd.Sig) {
		return Held{}, fmt.Errorf("%w: not the organisation root's signature", ErrDelegation)
	}
	var d Delegation
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		return Held{}, fmt.Errorf("%w: %v", ErrDelegation, err)
	}
	if d.OrgID != orgID {
		return Held{}, fmt.Errorf("%w: it is organisation %q's, not %q's", ErrDelegation, d.OrgID, orgID)
	}
	if err := d.Valid(); err != nil {
		return Held{}, err
	}
	h := Held{Delegation: d, Until: d.End, signed: sd}
	if r := sd.Redate; r != nil {
		pub, _ := x509.ParsePKIXPublicKey(d.Redate)
		switch {
		case !KeySigned(pub, RedateMessage(sd.Body, r.End), r.Sig):
			return Held{}, fmt.Errorf("%w: the re-date is not signed by the version's re-date key", ErrDelegation)
		case !r.End.After(d.End):
			return Held{}, fmt.Errorf("%w: the re-date does not extend the version", ErrDelegation)
		case r.End.After(d.Horizon):
			return Held{}, fmt.Errorf("%w: the re-date ends past the version's horizon %s", ErrDelegation, d.Horizon.UTC().Format(time.RFC3339))
		}
		h.Until = r.End
	}
	return h, nil
}

// KeySigned reports whether sig is pub's signature of msg (ECDSA over its
// SHA-256, Ed25519 over the message).
func KeySigned(pub crypto.PublicKey, msg, sig []byte) bool {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(pub, sum[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(pub, msg, sig)
	}
	return false
}

// Verifier holds the newest version of one organisation taken, persisted
// in a file: a peer's, and the hosted signer's.
type Verifier struct {
	mu    sync.Mutex
	root  *x509.Certificate
	orgID string
	path  string
	held  *Held
}

// NewVerifier is the verifier of organisation orgID with root, holding the
// version persisted at path (none when the file does not exist).
func NewVerifier(root *x509.Certificate, orgID, path string) (*Verifier, error) {
	v := &Verifier{root: root, orgID: orgID, path: path}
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
	h, err := Verify(sd, root, orgID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	v.held = &h
	return v, nil
}

// Take takes sd when it verifies and is newer than the version held
// (HostedIssuer.tla PeerTake, Newer): written to the file before use. It
// reports whether it took it; an older or equal one is not an error.
func (v *Verifier) Take(sd SignedDelegation) (bool, error) {
	h, err := Verify(sd, v.root, v.orgID)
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
func (v *Verifier) Held() *Held {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.held == nil {
		return nil
	}
	h := *v.held
	return &h
}

// Signed is the version held as signed (JSON), nil for none.
func (v *Verifier) Signed() []byte {
	h := v.Held()
	if h == nil {
		return nil
	}
	b, _ := json.Marshal(h.signed)
	return b
}

// Check is the check of a hosted certificate at now against the version
// held (HostedIssuer.tla Admits): signed by that version's delegate key,
// its entry (recomputed from its salt, name, key, groups and names) listed
// and not revoked, every nfltr URI SAN in the organisation's domain,
// inside the certificate's and the version's life. It is the version
// checked against; the certificate's end is the earlier of the two ends.
func (v *Verifier) Check(leaf *x509.Certificate, now time.Time) (Held, time.Time, error) {
	h := v.Held() // the newest version taken, not the certificate's (Fable #1)
	if h == nil {
		return Held{}, time.Time{}, fmt.Errorf("%w: no delegation held", ErrDelegation)
	}
	if !now.Before(h.Until) {
		return Held{}, time.Time{}, fmt.Errorf("%w: the delegation ended at %s", ErrDelegation, h.Until.UTC().Format(time.RFC3339))
	}
	if leaf.SignatureAlgorithm != x509.PureEd25519 || !ed25519.Verify(h.Delegate, leaf.RawTBSCertificate, leaf.Signature) { // that version's key (Fable #3)
		return Held{}, time.Time{}, fmt.Errorf("%w: not signed by the delegate key of version %d", ErrDelegation, h.Number)
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return Held{}, time.Time{}, fmt.Errorf("%w: the certificate is not valid at %s", ErrDelegation, now.UTC().Format(time.RFC3339))
	}
	if slices.ContainsFunc(leaf.URIs, func(u *url.URL) bool { return u.Scheme == "nfltr" && u.Host != Domain(v.orgID) }) {
		return Held{}, time.Time{}, fmt.Errorf("%w: not a hosted certificate of %s", ErrDelegation, v.orgID)
	}
	e, err := LeafEntry(leaf)
	if err != nil {
		return Held{}, time.Time{}, err
	}
	if !h.Lists(e) {
		return Held{}, time.Time{}, fmt.Errorf("%w: %q with this key, groups and names is not a listed, unrevoked member of version %d", ErrDelegation, leaf.Subject.CommonName, h.Number)
	}
	until := leaf.NotAfter
	if h.Until.Before(until) {
		until = h.Until
	}
	return *h, until, nil
}

// writeFile replaces path whole with data, readable by its owner only.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// The hosted signer's route (the relay server's
// /api/v1/org-hosted/<org id>/<op>): "delegate" (GET: its key), "version"
// (GET: the newest version held; PUT: a version for it to take) and
// "renew" (POST: a hosted renewal). Like the mailbox it is untrusted: a
// peer takes a version by the root's signature, never by where it came
// from.

// Path is the hosted signer's route for orgID and op.
func Path(orgID, op string) string {
	return "/api/v1/org-hosted/" + url.PathEscape(orgID) + "/" + op
}

// MaxBody bounds a version (100000 entries and as many CRL hashes, base64
// in JSON) and a renewal's body.
const MaxBody = 10 << 20

// Key is the delegate key answer; Cert a renewal's question and answer: a
// certificate (DER). The question needs no chain: the renewal copies only
// what the certificate's entry pins.
type (
	Key  struct{ Delegate []byte }
	Cert struct{ Cert []byte }
)

// Suspend is a suspend's question (POST suspend): the member's name. The
// hosted signer then renews it no more until a version the root signed
// later lists its entry in Resume (HostedIssuer.tla Suspend, Resume).
type Suspend struct{ Name string }
