// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgmachine_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orggossip"
	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/org/orgmachine"
	"github.com/nfltr/relay/org/orgmachine/orgmachinetest"
)

var _ orggossip.RevokeTaker = (*orgmachine.Machine)(nil) // a peer's head exchange carries its revokes here too

// signedRevoke is a revoke of request id of org, signed by a fresh key in
// a certificate of its own (TakeGrantRevoke checks the key signed it; a
// serving machine applies it only to the grants that key approved).
func signedRevoke(t *testing.T, org, id string) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(orgid.GrantAct{OrgID: org, Act: orgid.GrantRevokeAct, ID: id})
	raw, _ := json.Marshal(orgid.SignedAct{Body: body, Sig: ed25519.Sign(key, append([]byte(orgid.GrantActPrefix), body...)), Cert: der})
	return raw
}

// The machine nfltr up serves with takes a direct grant's revoke (from an
// approver's revoke mailbox, or a peer's head exchange) and keeps it for
// its restart (spec/crossgrant/CrossGrant.tla RevokeKept, mutant
// revoke-lost-on-restart).
func TestMachineKeepsDirectRevokesAcrossARestart(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web-1", now, "web")
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rev := signedRevoke(t, m.OrgID(), "r-1")
	changed := m.Changed()
	if !m.TakeRevokes([][]byte{rev}) {
		t.Fatal("the machine did not take the revoke")
	}
	select {
	case <-changed:
	default:
		t.Fatal("a revoke taken does not check the held sessions again")
	}
	if m.TakeRevokes([][]byte{rev}) {
		t.Fatal("the same revoke taken twice")
	}
	if m.TakeRevokes([][]byte{signedRevoke(t, "o-another", "r-2")}) {
		t.Fatal("a revoke of another organisation taken")
	}
	again, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Verifier().Gossip(nil).Revokes; len(got) != 1 {
		t.Fatalf("after a restart the machine holds %d revokes, want 1", len(got))
	}
}
