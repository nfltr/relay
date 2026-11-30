// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"bytes"
	"testing"

	"github.com/nfltr/relay/client/orglog"
)

// redeemAs is a redeem of a code as web (the issuer's account's machine of
// that name, so its certificate carries mid): the request and its
// certificate.
func (o *logOrg) redeemAs(t *testing.T) (EnrolRequest, []byte, []byte) {
	t.Helper()
	o.iss.SetMovePolicy(ownAccount)
	ck := o.code(t, o.owner, "db")
	k := newKey(t)
	req := EnrolRequest{CSR: csr(t, k, "web"), MachineID: mid, Entry: o.sign(t, ck, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: "web"})}
	der, _, err := o.iss.EnrolByLog(req, t0)
	if err != nil {
		t.Fatal(err)
	}
	return req, der, k
}

// a2a_keytransfer.pv Token for a code (lane ADMINANY2): an issuer with an
// A2A root seals the machine's key into a redeem's answer, to the key it
// certified for that entry, signed with the entry (EntryKeyID: the code's
// signature over the machine's key, as a token's MAC over its CSR); the
// machine opens it only as its own entry's answer (mutant any-token).
func TestRedeemedMachineOpensItsKey(t *testing.T) {
	o := newLogOrg(t)
	req, der, k := o.redeemAs(t)
	km := bytes.Repeat([]byte{7}, 32)
	sk, err := o.iss.SealLoggedKey(req, der, mid+".1", km)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenMachineKey(sk, EntryKeyID(req.Entry), der, o.iss.Cert().Raw, o.rootCrt, k, t0)
	if err != nil || !bytes.Equal(got, km) {
		t.Fatalf("OpenMachineKey = %x, %v; want %x", got, err, km)
	}
	if _, err := OpenMachineKey(sk, EntryKeyID([]byte("another entry")), der, o.iss.Cert().Raw, o.rootCrt, k, t0); err == nil {
		t.Fatal("opened as another entry's answer")
	}
}

// The issuer seals a redeem's key only to the certificate it issued for
// that entry's key: not another machine's, not under another machine id,
// not for an entry over another key (a2a_keytransfer.pv km.cert, km.rcpt).
func TestSealLoggedKeyOnlyForItsEntry(t *testing.T) {
	o := newLogOrg(t)
	req, der, _ := o.redeemAs(t)
	other, _, err := o.redeem(t, o.code(t, o.owner, "db"), "db-2")
	if err != nil {
		t.Fatal(err)
	}
	another := req
	another.CSR = csr(t, newKey(t), "web")
	km := bytes.Repeat([]byte{7}, 32)
	for _, tc := range []struct {
		name  string
		req   EnrolRequest
		cert  []byte
		keyID string
	}{
		{"another machine's certificate", req, other.Raw, mid + ".1"},
		{"another key than the entry's", another, der, mid + ".1"},
		{"another machine's key id", req, der, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb.1"},
		{"no entry", EnrolRequest{CSR: req.CSR}, der, mid + ".1"},
	} {
		if _, err := o.iss.SealLoggedKey(tc.req, tc.cert, tc.keyID, km); err == nil {
			t.Errorf("%s: sealed; want refused", tc.name)
		}
	}
}
