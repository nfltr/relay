// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// Members renew through the relay (r112 HOSTEDMEMBER; the relay server's
// spec/HostedIssuer/README.md, Chain format): orgid.Verifier checks a
// certificate presented with no issuer against the newest delegation it
// holds. One test per constraint (README Invariants and mutants.txt).

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orghosted"
	"github.com/nfltr/relay/client/orgid"
)

// hostedOrg is a hosted organisation with members s (web) and a (db), its
// delegate and re-date keys, and the verifier o.ver using hosted
// certificates (UseHosted) with the first version taken.
type hostedOrg struct {
	*org
	s, a     *x509.Certificate
	sk       ed25519.PrivateKey
	delegate ed25519.PrivateKey
	redate   *ecdsa.PrivateKey
	n        int64
}

func newHostedOrg(t *testing.T) *hostedOrg {
	t.Helper()
	h := &hostedOrg{org: newOrg(t), delegate: newKey(t)}
	var err error
	if h.redate, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	h.iss.SetHosted(true)
	h.s, h.sk = h.enrol(t, "s", "web")
	h.a, _ = h.enrol(t, "a", "db")
	if err := h.ver.UseHosted(filepath.Join(t.TempDir(), "delegation.json")); err != nil {
		t.Fatal(err)
	}
	h.takeVersion(t, h.version(t, t0))
	h.stamp(t, t0, t0)
	return h
}

// stamp gives the verifier the hosted signer's stamp (h.delegate) at `at`
// over the issuer's CRL signed at crlAt (the relay server's hostedStamps;
// spec/HostedIssuer/HostedRemove.tla Stamp, PeerTake).
func (h *hostedOrg) stamp(t *testing.T, crlAt, at time.Time) {
	t.Helper()
	if err := h.ver.TakeStamp(h.stampOf(t, h.delegate, crlAt, at), at); err != nil {
		t.Fatalf("stamp not taken: %v", err)
	}
}

// stampOf is key's stamp at `at` over the issuer's CRL signed at crlAt.
func (h *hostedOrg) stampOf(t *testing.T, key ed25519.PrivateKey, crlAt, at time.Time) orghosted.StampAnswer {
	t.Helper()
	der, err := h.iss.CRL(crlAt)
	if err != nil {
		t.Fatal(err)
	}
	return stampOver(t, key, h.iss.OrgID(), der, h.iss.Cert().Raw, at)
}

// stampOver is key's stamp at `at` over the CRL der of issuer.
func stampOver(t *testing.T, key ed25519.PrivateKey, orgID string, der, issuer []byte, at time.Time) orghosted.StampAnswer {
	t.Helper()
	l, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := orghosted.SignStamp(key, orghosted.Stamp{OrgID: orgID, Number: l.Number.Int64(), CRLHash: orghosted.CRLHash(der), At: at})
	if err != nil {
		t.Fatal(err)
	}
	return orghosted.StampAnswer{Stamp: ss, CRL: der, Issuer: issuer}
}

// version is the root's next version at `at`, its delegate key h.delegate.
func (h *hostedOrg) version(t *testing.T, at time.Time) orghosted.SignedDelegation {
	t.Helper()
	h.n++
	d, err := h.iss.HostedDelegation(h.n, h.delegate.Public().(ed25519.PublicKey), h.redate.Public(), at)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := SignDelegation(h.root, d)
	if err != nil {
		t.Fatal(err)
	}
	return sd
}

func (h *hostedOrg) takeVersion(t *testing.T, sd orghosted.SignedDelegation) {
	t.Helper()
	if ok, err := h.ver.TakeDelegation(sd); !ok || err != nil {
		t.Fatalf("delegation not taken: %v %v", ok, err)
	}
}

// renew is the hosted signer's renewal of leaf at now (its salt, name,
// key, groups and names), signed by key, ending by until.
func (h *hostedOrg) renew(t *testing.T, key ed25519.PrivateKey, leaf *x509.Certificate, now, until time.Time) *x509.Certificate {
	t.Helper()
	salt, err := base64.RawURLEncoding.DecodeString(orghosted.URIValue(leaf, orghosted.SaltURIPath))
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, issueHosted(t, key, h.iss.OrgID(), leaf.Subject.CommonName, leaf.Subject.OrganizationalUnit,
		leaf.PublicKey.(ed25519.PublicKey), salt, orghosted.NamesOf(leaf), now, until))
}

// The root's machine off past the issuer's certificate and CRL: a member
// renewed by the hosted signer is admitted with no issuer, by name and
// group, under the hosted signer's daily stamp over the issuer's last CRL,
// its session ending by the stamp's and the delegation's end; with an
// issuer presented, the issuer form is checked as before (and refused
// here: the issuer's CRL lapsed).
func TestHostedMemberAdmittedWithNoIssuer(t *testing.T) {
	h := newHostedOrg(t)
	now := t0.Add(30 * time.Hour) // s's issuer certificate ended at 24 h; its last CRL (t0) lapsed at 24 h
	h.stamp(t, t0, now.Add(-time.Hour))
	c := h.renew(t, h.delegate, h.s, now.Add(-time.Hour), h.ver.Root().NotAfter)
	got, err := h.ver.Check(c, nil, orgid.Peer{Name: "s", Group: "web"}, now)
	if err != nil {
		t.Fatalf("a hosted renewal refused: %v", err)
	}
	if got.Name != "s" || !slices.Equal(got.Groups, []string{"web"}) || got.MachineID != orgid.MachineID(h.s) || got.Until.After(now.Add(orghosted.StampLife-time.Hour)) {
		t.Fatalf("checked as %+v", got)
	}
	if _, err := h.ver.Check(c, nil, orgid.Peer{Name: "a"}, now); err == nil {
		t.Fatal("s's hosted certificate admitted as a")
	}
	if _, err := h.ver.Check(c, nil, orgid.Peer{Group: "db"}, now); err == nil {
		t.Fatal("s's hosted certificate admitted to group db")
	}
	if _, err := h.ver.Check(c, h.iss.Cert(), orgid.Peer{}, now); err == nil {
		t.Fatal("a hosted certificate presented with an issuer admitted (the issuer did not sign it)")
	}
}

// hosted-until-cert (HostedIssuer.tla DelegationEnds): a hosted
// certificate never outlives its delegation, whatever its NotAfter.
func TestHostedMemberEndsWithTheDelegation(t *testing.T) {
	h := newHostedOrg(t)
	end := h.ver.Root().NotAfter
	c := h.renew(t, h.delegate, h.s, t0.Add(orghosted.DelegationLife-time.Hour), end) // ends an hour past the delegation
	h.stamp(t, t0, t0.Add(orghosted.DelegationLife-time.Hour))
	got, err := h.ver.Check(c, nil, orgid.Peer{}, t0.Add(orghosted.DelegationLife-30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if want := t0.Add(orghosted.DelegationLife); got.Until.After(want) {
		t.Fatalf("the session lasts to %s, past the delegation's end %s", got.Until, want)
	}
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, t0.Add(orghosted.DelegationLife)); err == nil {
		t.Fatal("admitted at the delegation's end")
	}
}

// The root revokes the delegation (a newer version with another delegate
// key, HostedIssuer.tla RootReplaceKey, OldKeyRefused): a certificate the
// revoked key signed is refused once the verifier takes it, and the
// version a member's chain carries cannot bring the old one back
// (peer-uses-chain-version).
func TestHostedMemberDelegationRevoked(t *testing.T) {
	h := newHostedOrg(t)
	old := h.renew(t, h.delegate, h.s, t0.Add(time.Hour), t0.Add(orghosted.DelegationLife))
	h.n = 0
	v1 := h.version(t, t0) // the version the old certificate's chain carries
	h.delegate = newKey(t)
	h.takeVersion(t, h.version(t, t0.Add(2*time.Hour)))
	now := t0.Add(3 * time.Hour)
	fresh := h.renew(t, h.delegate, h.s, now, t0.Add(orghosted.DelegationLife))
	if _, err := h.ver.Check(fresh, nil, orgid.Peer{}, now); err == nil || !strings.Contains(err.Error(), "stamp") {
		t.Fatalf("admitted under the revoked delegate key's stamp: %v", err)
	}
	h.stamp(t, now, now) // the new delegate key's
	if _, err := h.ver.Check(old, nil, orgid.Peer{}, now); err == nil {
		t.Fatal("a certificate of the revoked delegate key admitted")
	}
	if ok, _ := h.ver.TakeDelegation(v1); ok {
		t.Fatal("the older version a chain carries was taken")
	}
	if _, err := h.ver.Check(old, nil, orgid.Peer{}, now); err == nil {
		t.Fatal("a certificate of the revoked delegate key admitted after its chain's version was offered")
	}
	if _, err := h.ver.Check(fresh, nil, orgid.Peer{}, now); err != nil {
		t.Fatalf("a certificate of the new delegate key refused: %v", err)
	}
}

// The hosted signer cannot widen a member's names or enrol one (r112
// HOSTEDSIGNERA's entry, checked here through orgid.Verifier): another
// person (the member log refuses it too), another app (the entry alone),
// or a key the root never listed, is refused.
func TestHostedMemberNamesPinned(t *testing.T) {
	h := newHostedOrg(t)
	now := t0.Add(time.Hour)
	salt, _ := base64.RawURLEncoding.DecodeString(orghosted.URIValue(h.s, orghosted.SaltURIPath))
	n := orghosted.NamesOf(h.s)
	for _, w := range []orghosted.Names{{Machine: n.Machine, Person: "thief@example.com", App: n.App}, {Machine: n.Machine, Person: n.Person, App: "other"}} {
		wider := parse(t, issueHosted(t, h.delegate, h.iss.OrgID(), "s", []string{"web"}, h.s.PublicKey.(ed25519.PublicKey), salt, w, now, t0.Add(orghosted.DelegationLife)))
		if _, err := h.ver.Check(wider, nil, orgid.Peer{}, now); err == nil {
			t.Fatalf("a hosted certificate naming %+v admitted", w)
		}
	}
	stranger := newKey(t)
	x := parse(t, issueHosted(t, h.delegate, h.iss.OrgID(), "x", []string{"web"}, stranger.Public().(ed25519.PublicKey), salt, orghosted.Names{}, now, t0.Add(orghosted.DelegationLife)))
	if _, err := h.ver.Check(x, nil, orgid.Peer{}, now); err == nil {
		t.Fatal("a machine the root never enrolled admitted")
	}
}

// Older peers fail closed: the certificate file of a hosted member
// (orgid.Chain, its delegation tagged NFLTR ORG DELEGATION) presents its
// leaf alone in TLS (delegation-as-certificate), and a verifier without
// UseHosted (today's peers) refuses a certificate with no issuer.
func TestHostedMemberOlderPeerFailsClosed(t *testing.T) {
	h := newHostedOrg(t)
	now := t0.Add(time.Hour)
	c := h.renew(t, h.sk, h.s, now, t0.Add(orghosted.DelegationLife)) // any signer: an older peer must refuse on the form
	sd := h.version(t, t0)
	el, err := orgid.Chain{Delegation: &sd}.PEM()
	if err != nil {
		t.Fatal(err)
	}
	file := slices.Concat(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), el)
	pk, err := x509.MarshalPKCS8PrivateKey(h.sk)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	if err != nil {
		t.Fatalf("a hosted member's certificate file is not a TLS pair: %v", err)
	}
	if len(pair.Certificate) != 1 {
		t.Fatalf("TLS presents %d certificates of a hosted member's file, want its leaf alone", len(pair.Certificate))
	}
	older := newOrg(t) // a hosted organisation whose verifier is today's: no UseHosted
	older.iss.SetHosted(true)
	om, _ := older.enrol(t, "s", "web")
	oh := &hostedOrg{org: older}
	if _, err := older.ver.Check(oh.renew(t, h.delegate, om, now, t0.Add(orghosted.DelegationLife)), nil, orgid.Peer{}, now); err == nil {
		t.Fatal("a verifier without UseHosted admitted a hosted certificate")
	}
}

// Old chain files load unchanged (chain-issuer-untagged): a file written
// before the hosted issuer (leaf, issuer, SSH host certificate) is the
// issuer form; one with no chain element, or two, is refused.
func TestChainFileForms(t *testing.T) {
	o := newOrg(t)
	leaf, _ := o.enrol(t, "s", "web")
	cert := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	host := pem.EncodeToMemory(&pem.Block{Type: "NFLTR SSH HOST CERTIFICATE", Bytes: []byte("host")})
	l, ch, err := orgid.ParseChain(slices.Concat(cert(leaf), cert(o.iss.Cert()), host))
	if err != nil || !l.Equal(leaf) || ch.Issuer == nil || !ch.Issuer.Equal(o.iss.Cert()) || ch.Delegation != nil {
		t.Fatalf("an old chain file: %v %+v", err, ch)
	}
	sd := orghosted.SignedDelegation{Body: []byte(`{}`), Sig: []byte{1}}
	el, err := orgid.Chain{Delegation: &sd}.PEM()
	if err != nil {
		t.Fatal(err)
	}
	if _, ch, err := orgid.ParseChain(slices.Concat(cert(leaf), el, host)); err != nil || ch.Issuer != nil || ch.Delegation == nil || string(ch.Delegation.Body) != `{}` {
		t.Fatalf("a hosted chain file: %v %+v", err, ch)
	}
	for name, f := range map[string][]byte{"no element": cert(leaf), "two": slices.Concat(cert(leaf), cert(o.iss.Cert()), el), "nothing": host} {
		if _, _, err := orgid.ParseChain(f); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := (orgid.Chain{}).PEM(); err == nil {
		t.Fatal("an empty chain element written")
	}
}

// A delegation file that does not verify under the root the verifier
// trusts (a rotated-out root's, another organisation's) is dropped:
// UseHosted holds none and takes the root's next one (stale-delegation-fails-open).
func TestHostedMemberStaleDelegationFileDropped(t *testing.T) {
	other := newHostedOrg(t)
	path := filepath.Join(t.TempDir(), "delegation.json")
	if err := other.ver.UseHosted(path); err != nil {
		t.Fatal(err)
	}
	other.takeVersion(t, other.version(t, t0.Add(time.Hour)))
	h := newHostedOrg(t)
	if err := h.ver.UseHosted(path); err != nil {
		t.Fatalf("another root's delegation file: %v", err)
	}
	if _, err := h.ver.HostedSigned(); err == nil {
		t.Fatal("another root's delegation held")
	}
	h.takeVersion(t, h.version(t, t0.Add(2*time.Hour)))
}
