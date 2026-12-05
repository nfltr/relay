// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The hosted issuer's peer and signer checks, one test per mutant of the
// relay server's spec/HostedIssuer (README, Invariants): each mutant's
// behaviour is offered and must be refused.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
)

// hosted is an organisation with a root, a re-date key, a delegate key
// and two members, s and a.
type hosted struct {
	o        *org
	orgID    string
	redate   *ecdsa.PrivateKey
	delegate ed25519.PrivateKey
	keys     map[string]ed25519.PrivateKey
	salts    map[string][]byte
	entries  map[string][]byte
	number   int64
}

func newHosted(t *testing.T) *hosted {
	t.Helper()
	o := newOrg(t)
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &hosted{o: o, orgID: o.iss.OrgID(), redate: rk, delegate: newKey(t),
		keys: map[string]ed25519.PrivateKey{}, salts: map[string][]byte{}, entries: map[string][]byte{}}
	for _, m := range []string{"s", "a"} {
		h.keys[m] = newKey(t)
		if h.salts[m], h.entries[m], err = NewEntry(m, h.keys[m].Public().(ed25519.PublicKey), []string{"web"}); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// version is the root's next version at signed listing members, revoking
// revoked.
func (h *hosted) version(t *testing.T, signed time.Time, members, revoked []string) orgid.SignedDelegation {
	t.Helper()
	h.number++
	rd, err := x509.MarshalPKIXPublicKey(h.redate.Public())
	if err != nil {
		t.Fatal(err)
	}
	d := orgid.Delegation{OrgID: h.orgID, Number: h.number, SignedAt: signed, End: signed.Add(orgid.DelegationLife),
		Horizon: signed.Add(orgid.HorizonLife), Entries: [][]byte{}, CRL: [][]byte{},
		Delegate: h.delegate.Public().(ed25519.PublicKey), Redate: rd}
	for _, m := range members {
		d.Entries = append(d.Entries, h.entries[m])
	}
	for _, m := range revoked {
		d.CRL = append(d.CRL, h.entries[m])
	}
	sd, err := SignDelegation(h.o.root, d)
	if err != nil {
		t.Fatal(err)
	}
	return sd
}

// cert is a hosted certificate of member m signed by key at now.
func (h *hosted) cert(t *testing.T, key ed25519.PrivateKey, m string, now time.Time) *x509.Certificate {
	t.Helper()
	der, err := orgid.IssueHosted(key, h.orgID, m, []string{"web"}, h.keys[m].Public().(ed25519.PublicKey), h.salts[m], nil, now, now.Add(orgid.DelegationLife))
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, der)
}

func (h *hosted) peer(t *testing.T, path string) *orgid.HostedVerifier {
	t.Helper()
	v, err := orgid.NewHostedVerifier(h.o.rootCrt, path)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func take(t *testing.T, v *orgid.HostedVerifier, sd orgid.SignedDelegation) {
	t.Helper()
	if ok, err := v.Take(sd); !ok || err != nil {
		t.Fatalf("version not taken: %v %v", ok, err)
	}
}

func TestHostedAdmitsListedMember(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s", "a"}, nil))
	c, err := v.Check(h.cert(t, h.delegate, "s", t0), t0.Add(time.Hour))
	if err != nil || c.Name != "s" || !c.Until.Equal(t0.Add(orgid.HostedCertLife)) {
		t.Fatalf("listed member: %+v %v", c, err)
	}
	if _, err := v.Check(h.cert(t, newKey(t), "s", t0), t0.Add(time.Hour)); err == nil {
		t.Fatal("a certificate another key signed was admitted")
	}
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0), t0.Add(orgid.DelegationLife+time.Hour)); err == nil {
		t.Fatal("admitted past the delegation's end")
	}
}

// mem-from-cert-version (Fable #1): a certificate issued while m was
// listed is refused once the peer holds the version removing m.
func TestHostedMutantMemFromCertVersion(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s", "a"}, nil))
	c := h.cert(t, h.delegate, "s", t0)
	take(t, v, h.version(t, t0.Add(time.Minute), []string{"a"}, nil))
	if _, err := v.Check(c, t0.Add(2*time.Minute)); !errors.Is(err, orgid.ErrDelegation) {
		t.Fatalf("a removed member's certificate from the older version was admitted: %v", err)
	}
	take(t, v, h.version(t, t0.Add(3*time.Minute), []string{"s", "a"}, []string{"s"}))
	if _, err := v.Check(c, t0.Add(4*time.Minute)); err == nil {
		t.Fatal("a revoked member was admitted")
	}
}

// redate-past-horizon: neither the re-date signer nor the peer extends a
// version past its horizon.
func TestHostedMutantRedatePastHorizon(t *testing.T) {
	h := newHosted(t)
	sd := h.version(t, t0, []string{"s"}, nil)
	past := t0.Add(orgid.HorizonLife + time.Hour)
	if _, err := RedateDelegation(h.redate, sd, past); err == nil {
		t.Fatal("re-dated past the horizon")
	}
	sig, err := ecdsa.SignASN1(rand.Reader, h.redate, sha(orgid.RedateMessage(sd.Body, past)))
	if err != nil {
		t.Fatal(err)
	}
	sd.Redate = &orgid.Redating{End: past, Sig: sig}
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	if ok, err := v.Take(sd); ok || err == nil {
		t.Fatal("the peer took a re-date past the horizon")
	}
	ok, err := RedateDelegation(h.redate, h.version(t, t0, []string{"s"}, nil), t0.Add(orgid.HorizonLife))
	if err != nil {
		t.Fatal(err)
	}
	take(t, v, ok)
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0.Add(orgid.HorizonLife-time.Hour)), t0.Add(orgid.HorizonLife-time.Minute)); err != nil {
		t.Fatalf("a re-date up to the horizon does not admit: %v", err)
	}
}

// redate-changes-content: a re-date of content the root did not sign is
// refused, though the re-date key signed it.
func TestHostedMutantRedateChangesContent(t *testing.T) {
	h := newHosted(t)
	sd := h.version(t, t0, []string{"a"}, nil)
	var d orgid.Delegation
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		t.Fatal(err)
	}
	d.Entries = append(d.Entries, h.entries["s"])
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := RedateDelegation(h.redate, orgid.SignedDelegation{Body: body, Sig: sd.Sig}, t0.Add(8*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	if ok, err := v.Take(forged); ok || err == nil {
		t.Fatal("the peer took a re-date changing the root's content")
	}
}

// old-delegate-key-accepted (Fable #3): once the peer holds the version
// replacing the delegate key, the old key's certificates are refused.
func TestHostedMutantOldDelegateKeyAccepted(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s"}, nil))
	old := h.delegate
	h.delegate = newKey(t)
	take(t, v, h.version(t, t0.Add(time.Minute), []string{"s"}, nil))
	if _, err := v.Check(h.cert(t, old, "s", t0.Add(2*time.Minute)), t0.Add(3*time.Minute)); err == nil {
		t.Fatal("the replaced delegate key's certificate was admitted")
	}
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0.Add(2*time.Minute)), t0.Add(3*time.Minute)); err != nil {
		t.Fatalf("the new delegate key's certificate: %v", err)
	}
}

// peer-forgets-version (Fable #4): after a restart the peer still holds
// the newest version and refuses the older one replayed.
func TestHostedMutantPeerForgetsVersion(t *testing.T) {
	h := newHosted(t)
	path := filepath.Join(t.TempDir(), "d.json")
	v := h.peer(t, path)
	v1 := h.version(t, t0, []string{"s", "a"}, nil)
	take(t, v, v1)
	take(t, v, h.version(t, t0.Add(time.Minute), []string{"a"}, nil))
	v = h.peer(t, path) // the restart
	if ok, _ := v.Take(v1); ok {
		t.Fatal("after a restart the peer took the older version again")
	}
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0.Add(2*time.Minute)), t0.Add(3*time.Minute)); err == nil {
		t.Fatal("after a restart a removed member was admitted")
	}
}

// peer-takes-older: a re-date of the version before the one held, though
// it ends later, is not taken.
func TestHostedMutantPeerTakesOlder(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	v1 := h.version(t, t0, []string{"s", "a"}, nil)
	take(t, v, h.version(t, t0.Add(time.Minute), []string{"a"}, nil))
	r, err := RedateDelegation(h.redate, v1, t0.Add(20*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := v.Take(r); ok {
		t.Fatal("the peer took a re-date of an older version")
	}
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0.Add(2*time.Minute)), t0.Add(3*time.Minute)); err == nil {
		t.Fatal("a removed member was admitted")
	}
}

// hosted-rekey-old-key (Fable #9): the hosted signer renews only with the
// same key; the peer refuses a certificate whose key the entry does not pin.
func TestHostedMutantRekeyOldKey(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s"}, nil))
	held := v.Held()
	cur := h.cert(t, h.delegate, "s", t0)
	nk := newKey(t).Public().(ed25519.PublicKey)
	if _, err := orgid.HostedRenew(h.delegate, *held, cur, nk, t0.Add(time.Hour)); !errors.Is(err, orgid.ErrDelegation) {
		t.Fatalf("the hosted signer renewed with a new key: %v", err)
	}
	der, err := orgid.HostedRenew(h.delegate, *held, cur, h.keys["s"].Public().(ed25519.PublicKey), t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Check(parse(t, der), t0.Add(2*time.Hour)); err != nil {
		t.Fatalf("a same-key renewal: %v", err)
	}
	rekeyed, err := orgid.IssueHosted(h.delegate, h.orgID, "s", []string{"web"}, nk, h.salts["s"], []*url.URL{}, t0, t0.Add(orgid.HostedCertLife))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Check(parse(t, rekeyed), t0.Add(time.Hour)); err == nil {
		t.Fatal("the peer admitted a key the entry does not pin")
	}
}

func sha(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// renew-ignores-crl: the hosted signer does not renew a member the
// version revokes.
func TestHostedMutantRenewIgnoresCRL(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s"}, []string{"s"}))
	pub := h.keys["s"].Public().(ed25519.PublicKey)
	if _, err := orgid.HostedRenew(h.delegate, *v.Held(), h.cert(t, h.delegate, "s", t0), pub, t0.Add(time.Hour)); !errors.Is(err, orgid.ErrDelegation) {
		t.Fatalf("a revoked member was renewed: %v", err)
	}
}

// no-delegation-expiry: past the version's end the hosted signer renews
// nothing, and a renewal before it ends by it.
func TestHostedMutantNoDelegationExpiry(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s"}, nil))
	held, pub := *v.Held(), h.keys["s"].Public().(ed25519.PublicKey)
	cur := h.cert(t, h.delegate, "s", t0)
	der, err := orgid.HostedRenew(h.delegate, held, cur, pub, held.Until.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if c := parse(t, der); c.NotAfter.After(held.Until) {
		t.Fatalf("a renewal ends %v, after the version's end %v", c.NotAfter, held.Until)
	}
	if _, err := orgid.HostedRenew(h.delegate, held, cur, pub, held.Until); !errors.Is(err, orgid.ErrDelegation) {
		t.Fatalf("renewed past the version's end: %v", err)
	}
}
