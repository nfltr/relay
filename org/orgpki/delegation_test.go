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
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orghosted"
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
		if h.salts[m], h.entries[m], err = NewEntry(m, h.keys[m].Public().(ed25519.PublicKey), []string{"web"}, orghosted.Names{}); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// version is the root's next version at signed listing members, revoking
// revoked.
func (h *hosted) version(t *testing.T, signed time.Time, members, revoked []string) orghosted.SignedDelegation {
	t.Helper()
	h.number++
	rd, err := x509.MarshalPKIXPublicKey(h.redate.Public())
	if err != nil {
		t.Fatal(err)
	}
	d := orghosted.Delegation{OrgID: h.orgID, Number: h.number, SignedAt: signed, End: signed.Add(orghosted.DelegationLife),
		Horizon: signed.Add(orghosted.HorizonLife), Entries: [][]byte{}, CRL: [][]byte{},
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
	return parse(t, issueHosted(t, key, h.orgID, m, []string{"web"}, h.keys[m].Public().(ed25519.PublicKey), h.salts[m], orghosted.Names{}, now, now.Add(orghosted.DelegationLife)))
}

func (h *hosted) peer(t *testing.T, path string) *orgid.HostedVerifier {
	t.Helper()
	v, err := orgid.NewHostedVerifier(h.o.rootCrt, path)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func take(t *testing.T, v *orgid.HostedVerifier, sd orghosted.SignedDelegation) {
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
	if err != nil || c.Name != "s" || !c.Until.Equal(t0.Add(orghosted.CertLife)) {
		t.Fatalf("listed member: %+v %v", c, err)
	}
	if _, err := v.Check(h.cert(t, newKey(t), "s", t0), t0.Add(time.Hour)); err == nil {
		t.Fatal("a certificate another key signed was admitted")
	}
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0), t0.Add(orghosted.DelegationLife+time.Hour)); err == nil {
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
	if _, err := v.Check(c, t0.Add(2*time.Minute)); !errors.Is(err, orghosted.ErrDelegation) {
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
	past := t0.Add(orghosted.HorizonLife + time.Hour)
	if _, err := RedateDelegation(h.redate, sd, past); err == nil {
		t.Fatal("re-dated past the horizon")
	}
	sig, err := ecdsa.SignASN1(rand.Reader, h.redate, sha(orghosted.RedateMessage(sd.Body, past)))
	if err != nil {
		t.Fatal(err)
	}
	sd.Redate = &orghosted.Redating{End: past, Sig: sig}
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	if ok, err := v.Take(sd); ok || err == nil {
		t.Fatal("the peer took a re-date past the horizon")
	}
	ok, err := RedateDelegation(h.redate, h.version(t, t0, []string{"s"}, nil), t0.Add(orghosted.HorizonLife))
	if err != nil {
		t.Fatal(err)
	}
	take(t, v, ok)
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0.Add(orghosted.HorizonLife-time.Hour)), t0.Add(orghosted.HorizonLife-time.Minute)); err != nil {
		t.Fatalf("a re-date up to the horizon does not admit: %v", err)
	}
}

// redate-changes-content: a re-date of content the root did not sign is
// refused, though the re-date key signed it.
func TestHostedMutantRedateChangesContent(t *testing.T) {
	h := newHosted(t)
	sd := h.version(t, t0, []string{"a"}, nil)
	var d orghosted.Delegation
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		t.Fatal(err)
	}
	d.Entries = append(d.Entries, h.entries["s"])
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := RedateDelegation(h.redate, orghosted.SignedDelegation{Body: body, Sig: sd.Sig}, t0.Add(8*24*time.Hour))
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

// hosted-rekey-old-key (Fable #9): the peer refuses a certificate whose
// key the entry does not pin (the hosted signer's refusal: the relay
// server's org_hosted_test.go).
func TestHostedMutantRekeyOldKey(t *testing.T) {
	h := newHosted(t)
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s"}, nil))
	nk := newKey(t).Public().(ed25519.PublicKey)
	if _, err := v.Check(h.cert(t, h.delegate, "s", t0), t0.Add(time.Hour)); err != nil {
		t.Fatalf("the pinned key: %v", err)
	}
	rekeyed := parse(t, issueHosted(t, h.delegate, h.orgID, "s", []string{"web"}, nk, h.salts["s"], orghosted.Names{}, t0, t0.Add(orghosted.CertLife)))
	if _, err := v.Check(rekeyed, t0.Add(time.Hour)); err == nil {
		t.Fatal("the peer admitted a key the entry does not pin")
	}
}

func sha(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// issueHosted is a hosted certificate of organisation orgID for name,
// groups, pub and names carrying salt, signed by delegate from now for
// CertLife, ending by until (as the relay server's hosted signer issues).
func issueHosted(t *testing.T, delegate ed25519.PrivateKey, orgID, name string, groups []string, pub ed25519.PublicKey, salt []byte, n orghosted.Names, now, until time.Time) []byte {
	t.Helper()
	return issueHostedSN(t, delegate, orgID, name, groups, pub, salt, n, now, until, big.NewInt(time.Now().UnixNano()))
}

// issueHostedSN is issueHosted with serial sn (the relay's hosted signer
// keeps the renewed certificate's).
func issueHostedSN(t *testing.T, delegate ed25519.PrivateKey, orgID, name string, groups []string, pub ed25519.PublicKey, salt []byte, n orghosted.Names, now, until time.Time, sn *big.Int) []byte {
	t.Helper()
	end := now.Add(orghosted.CertLife)
	if until.Before(end) {
		end = until
	}
	us := []*url.URL{{Scheme: "nfltr", Host: orghosted.Domain(orgID), Path: orghosted.SaltURI(salt)}}
	if n.Machine != "" {
		us = append(us, &url.URL{Scheme: "nfltr", Host: orghosted.Domain(orgID), Path: orghosted.MachineURIPath + n.Machine})
	}
	if n.App != "" {
		us = append(us, &url.URL{Scheme: "nfltr", Host: orghosted.Domain(orgID), Path: orghosted.AppURIPath + n.App})
	}
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: name, OrganizationalUnit: groups},
		DNSNames: []string{name + "." + orghosted.Domain(orgID)}, NotBefore: now.Add(-time.Minute), NotAfter: end, URIs: us}
	if n.Person != "" {
		tmpl.EmailAddresses = []string{n.Person}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{Subject: pkix.Name{CommonName: "nfltr hosted signer"}}, pub, delegate)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// entry-no-names (r112 HOSTEDSIGNERA): the entry pins the machine, person
// and app names; a listed key's certificate with another person, app or
// machine id is refused (HostedIssuer.tla OnlyRootMembers).
func TestHostedMutantEntryNoNames(t *testing.T) {
	h := newHosted(t)
	pub := h.keys["s"].Public().(ed25519.PublicKey)
	n := orghosted.Names{Machine: "m-1", Person: "sam@example.com", App: "desk"}
	salt, e, err := NewEntry("s", pub, []string{"web"}, n)
	if err != nil {
		t.Fatal(err)
	}
	h.salts["s"], h.entries["s"] = salt, e
	v := h.peer(t, filepath.Join(t.TempDir(), "d.json"))
	take(t, v, h.version(t, t0, []string{"s"}, nil))
	at := t0.Add(time.Minute)
	if _, err := v.Check(parse(t, issueHosted(t, h.delegate, h.orgID, "s", []string{"web"}, pub, salt, n, t0, t0.Add(time.Hour))), at); err != nil {
		t.Fatalf("the entry's names: %v", err)
	}
	for _, m := range []orghosted.Names{{Machine: "m-2", Person: n.Person, App: n.App}, {Machine: n.Machine, Person: "boss@example.com", App: n.App},
		{Machine: n.Machine, Person: n.Person, App: "admin"}, {}} {
		if _, err := v.Check(parse(t, issueHosted(t, h.delegate, h.orgID, "s", []string{"web"}, pub, salt, m, t0, t0.Add(time.Hour))), at); !errors.Is(err, orghosted.ErrDelegation) {
			t.Fatalf("names %+v admitted: %v", m, err)
		}
	}
}
