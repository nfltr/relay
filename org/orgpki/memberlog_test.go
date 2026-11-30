// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The issuer as the member log's sequencer (memberlog.go; lane RH3;
// spec/onegroup/GroupIssuer.tla, spec/people/People.tla).

import (
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

type logOrg struct {
	*org
	id    string   // the log's genesis id
	kept  [][]byte // what the issuer's sink kept
	owner string
}

// newLogOrg is newOrg whose issuer sequences a member log the root began,
// with its owner a person.
func newLogOrg(t *testing.T) *logOrg {
	t.Helper()
	o := &logOrg{org: newOrg(t)}
	o.owner = OwnerPerson(o.iss.OrgID())
	g, err := MemberLogGenesis(o.root, o.iss.OrgID(), "org", [2]crypto.PublicKey{newKey(t).Public(), newKey(t).Public()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	e, err := orglog.Parse(g)
	if err != nil {
		t.Fatal(err)
	}
	o.id, o.kept = e.ID(), [][]byte{g}
	if err := o.iss.TakeMemberLog([][]byte{g}, func(l []byte) error { o.kept = append(o.kept, l); return nil }); err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: o.owner})
	return o
}

func (o *logOrg) head() (string, uint64) {
	ch := o.iss.MemberLog()
	e, _ := orglog.Parse(ch[len(ch)-1])
	return e.ID(), e.N
}

// sign is op signed by s on the issuer's head now.
func (o *logOrg) sign(t *testing.T, s crypto.Signer, op string, body any) []byte {
	t.Helper()
	h, n := o.head()
	line, err := SignLogEntry(s, o.id, h, n, op, body, t0)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func (o *logOrg) must(t *testing.T, s crypto.Signer, op string, body any) {
	t.Helper()
	if a, err := o.iss.AppendLog(o.sign(t, s, op, body), t0); err != nil || !a.Appended {
		t.Fatalf("%s: %v %+v", op, err, a)
	}
}

func encKey(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	k, err := orglog.EncodeKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyID(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	k, err := orglog.KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// code is a root-signed add code for person in groups: its one-shot key.
func (o *logOrg) code(t *testing.T, person string, groups ...string) ed25519.PrivateKey {
	t.Helper()
	ck := newKey(t)
	o.must(t, o.root, orglog.OpCode, orglog.Code{Key: encKey(t, ck.Public()), Person: person, Groups: groups, Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	return ck
}

// redeem enrols a new machine key as name by the code ck.
func (o *logOrg) redeem(t *testing.T, ck ed25519.PrivateKey, name string) (*x509.Certificate, ed25519.PrivateKey, error) {
	t.Helper()
	k := newKey(t)
	der, _, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, name), Entry: o.sign(t, ck, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: name})}, t0)
	if err != nil {
		return nil, nil, err
	}
	return parse(t, der), k, nil
}

func (o *logOrg) admitted(t *testing.T, c *x509.Certificate, at time.Time) error {
	t.Helper()
	if _, err := o.ver.TakeLog(o.iss.MemberLog()); err != nil {
		t.Fatal(err)
	}
	l, err := PinMemberLog(o.root.Public(), o.iss.MemberLog())
	if err != nil {
		t.Fatal(err)
	}
	(&verLog{log: l}).checkpoint(t, o.ver, o.root) // lane CHECKPOINT
	o.takeCRL(t, at)
	_, err = o.ver.Check(c, o.iss.Cert(), orgid.Peer{}, at)
	return err
}

// TestMemberLogAppendIsCompareAndSet: the issuer appends an entry only on
// the head it was signed on; a second signer on the same head is refused
// with the entry it lacks, catches up and signs again; the issuer's own
// key signs nothing the log takes (GroupIssuer.tla AppendEntry,
// LogOnlySigned: mutants append-stale, issuer-signs-entry).
func TestMemberLogAppendIsCompareAndSet(t *testing.T) {
	o := newLogOrg(t)
	a1 := o.sign(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"})
	a2 := o.sign(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "bob@example.com"}) // the same head
	if a, err := o.iss.AppendLog(a1, t0); err != nil || !a.Appended {
		t.Fatalf("first: %v", err)
	}
	a, err := o.iss.AppendLog(a2, t0)
	if !errors.Is(err, orglog.ErrStale) || a.Appended || len(a.Newer) != 1 || string(a.Newer[0]) != string(a1) {
		t.Fatalf("a second entry on the same head: %v %+v; want ErrStale with the first", err, a)
	}
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "bob@example.com"}) // re-signed on the new head
	if a, err := o.iss.AppendLog(a1, t0); err != nil || !a.Appended {
		t.Fatalf("an entry on the chain asked again: %v %+v", err, a)
	}
	if _, err := o.iss.AppendLog(o.sign(t, o.iss.key, orglog.OpPersonAdd, orglog.PersonAdd{Email: "eve@example.com"}), t0); !errors.Is(err, ErrRefused) {
		t.Fatalf("an entry the issuer's key signed: %v, want refused", err)
	}
	if got := len(o.kept); got != 4 { // genesis, owner, ana, bob
		t.Fatalf("the sink kept %d lines, want 4", got)
	}
	if st := o.iss.MemberLogState(); len(st.Persons) != 3 {
		t.Fatalf("persons %v", st.Persons)
	}
}

// TestEnrolByRedeem: a code the root signed, redeemed by the machine's
// own redeem entry: the issuer appends it and certifies the key by the
// log's name, person and groups; a verifier holding the log admits it;
// asked again (a lost answer), it certifies the key again; the code is
// one-shot (People.tla AppendRedeem).
func TestEnrolByRedeem(t *testing.T) {
	o := newLogOrg(t)
	ck := o.code(t, o.owner, "db")
	c, k, err := o.redeem(t, ck, "db-1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject.CommonName != "db-1" || !slices.Equal(c.Subject.OrganizationalUnit, []string{"db"}) || orgid.PersonOf(c) != "" { // a server's leaf names no person; the log names its owner
		t.Fatalf("leaf %s %v %q", c.Subject.CommonName, c.Subject.OrganizationalUnit, orgid.PersonOf(c))
	}
	if err := o.admitted(t, c, t0); err != nil {
		t.Fatalf("the verifier holding the log: %v", err)
	}
	h, n := o.head()
	again := o.iss.MemberLog()[n-1]
	if der, a, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, "db-1"), Entry: again}, t0); err != nil || der == nil || !a.Appended || a.Head != h {
		t.Fatalf("asked again: %v %+v", err, a)
	}
	if _, _, err := o.redeem(t, ck, "db-2"); !errors.Is(err, ErrRefused) {
		t.Fatalf("the code redeemed twice: %v", err)
	}
}

// TestEnrolByJoin: an invite the root signed, joined by the device's
// join entry: the invite's person with its first machine, in no group.
func TestEnrolByJoin(t *testing.T) {
	o := newLogOrg(t)
	ik := newKey(t)
	o.must(t, o.root, orglog.OpInvite, orglog.Invite{Key: encKey(t, ik.Public()), Email: "ana@example.com", Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	k := newKey(t)
	der, _, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, "ana-laptop"), Entry: o.sign(t, ik, orglog.OpJoin, orglog.Join{Key: encKey(t, k.Public()), Machine: "ana-laptop"})}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if c := parse(t, der); orgid.PersonOf(c) != "ana@example.com" || len(c.Subject.OrganizationalUnit) != 0 {
		t.Fatalf("leaf person %q groups %v", orgid.PersonOf(c), c.Subject.OrganizationalUnit)
	} else if err := o.admitted(t, c, t0); err != nil {
		t.Fatal(err)
	}
}

// TestEnrolEntryForAnotherKey: the relay cannot attach another key to a
// redeem entry: the request's CSR must be the entry's key.
func TestEnrolEntryForAnotherKey(t *testing.T) {
	o := newLogOrg(t)
	ck := o.code(t, o.owner, "db")
	k, other := newKey(t), newKey(t)
	entry := o.sign(t, ck, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: "db-1"})
	if _, _, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, other, "db-1"), Entry: entry}, t0); !errors.Is(err, ErrRefused) {
		t.Fatalf("another key's CSR: %v", err)
	}
	if st := o.iss.MemberLogState(); len(st.Machines) != 0 {
		t.Fatal("the entry was appended")
	}
}

// TestLeafOnlyForLoggedKey: under a member log the issuer certifies no
// key the log does not admit: a token's enrolment, a renewal to a new
// key; a renewal of the logged key is certified (GroupIssuer.tla
// LeafLogged, mutant leaf-unlogged-key).
func TestLeafOnlyForLoggedKey(t *testing.T) {
	o := newLogOrg(t)
	tok, err := o.iss.MakeToken("web-1", []string{"web"}, "m-web-1", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	req, err := NewEnrolRequest(tok, csr(t, k, "web-1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.Enrol(req, t0); !errors.Is(err, ErrRefused) {
		t.Fatalf("a token's key the log does not hold: %v", err)
	}
	c, mk, err := o.redeem(t, o.code(t, o.owner, "web"), "web-1")
	if err != nil {
		t.Fatal(err)
	}
	nk := newKey(t)
	if _, err := o.iss.Renew(NewRenewRequest(c.Raw, mk, csr(t, nk, "web-1")), t0.Add(time.Hour)); !errors.Is(err, ErrRefused) {
		t.Fatalf("a renewal to a key the log does not hold: %v", err)
	}
	der, err := o.iss.Renew(NewRenewRequest(c.Raw, mk, csr(t, mk, "web-1")), t0.Add(time.Hour))
	if err != nil {
		t.Fatalf("a renewal of the logged key: %v", err)
	}
	if err := o.admitted(t, parse(t, der), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// TestLogRemovalListsTheLeaf: a root-signed machine-remove lists the
// key's leaves in the next CRL and no leaf of it is issued again
// (GroupIssuer.tla CRL, mutants removal-not-listed, leaf-removed-key).
func TestLogRemovalListsTheLeaf(t *testing.T) {
	o := newLogOrg(t)
	c, k, err := o.redeem(t, o.code(t, o.owner, "db"), "db-1")
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpMachineRemove, orglog.MachineRemove{Key: keyID(t, k.Public())})
	if err := o.admitted(t, c, t0.Add(time.Minute)); err == nil {
		t.Fatal("a removed key's leaf admitted")
	}
	o.ver = nil
	crl, err := o.iss.CRL(t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !listedIn(t, crl, c) {
		t.Fatal("the CRL does not list the removed key's leaf")
	}
	if _, err := o.iss.Renew(NewRenewRequest(c.Raw, k, csr(t, k, "db-1")), t0.Add(time.Hour)); !errors.Is(err, ErrRefused) {
		t.Fatalf("a removed key renewed: %v", err)
	}
}

// TestLogMoveRenewsIntoItsGroups: a root-signed machine-move lists the
// key's leaves; its renewal carries the log's new groups
// (GroupIssuer.tla Issue, mutants move-keeps-old-cert, renew-old-groups).
func TestLogMoveRenewsIntoItsGroups(t *testing.T) {
	o := newLogOrg(t)
	c, k, err := o.redeem(t, o.code(t, o.owner, "db"), "db-1")
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpMachineMove, orglog.MachineMove{Key: keyID(t, k.Public()), Groups: []string{"web"}})
	crl, err := o.iss.CRL(t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !listedIn(t, crl, c) {
		t.Fatal("the CRL does not list the moved key's old leaf")
	}
	der, err := o.iss.Renew(NewRenewRequest(c.Raw, k, csr(t, k, "db-1")), t0.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if n := parse(t, der); !slices.Equal(n.Subject.OrganizationalUnit, []string{"web"}) {
		t.Fatalf("renewed into %v, want the log's [web]", n.Subject.OrganizationalUnit)
	}
}

// TestRedeemSignedBeforeARemovalIsRefused: a redeem signed on the head
// before the person's removal is stale once the removal is appended, and
// signed again on the new head it is invalid: the issuer never orders a
// removed person's machine after the removal (People.tla AppendRedeem,
// Stale, NoOrphan: mutant append-stale).
func TestRedeemSignedBeforeARemovalIsRefused(t *testing.T) {
	o := newLogOrg(t)
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"})
	ck := o.code(t, "ana@example.com", "db")
	k := newKey(t)
	early := o.sign(t, ck, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: "ana-1"})
	o.must(t, o.root, orglog.OpPersonRemove, orglog.PersonRemove{Email: "ana@example.com"})
	if _, a, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, "ana-1"), Entry: early}, t0); !errors.Is(err, orglog.ErrStale) || len(a.Newer) != 1 {
		t.Fatalf("a redeem signed before the removal: %v %+v; want ErrStale with the removal", err, a)
	}
	late := o.sign(t, ck, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: "ana-1"})
	if _, _, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, "ana-1"), Entry: late}, t0); !errors.Is(err, ErrRefused) || errors.Is(err, orglog.ErrStale) {
		t.Fatalf("signed again after the removal: %v; want refused", err)
	}
	if _, ok := o.iss.MemberLogState().Admits(keyID(t, k.Public())); ok {
		t.Fatal("a removed person's machine admitted")
	}
}

func listedIn(t *testing.T, der []byte, c *x509.Certificate) bool {
	t.Helper()
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(c.SerialNumber) == 0 })
}
