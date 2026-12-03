// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"encoding/hex"
	"testing"
)

// The enrol link's secret binds the offer's key, RP id and origin (nfltr
// spec/phoneapprove EnrolOwnKey, mutant enrol-unauthenticated): a changed
// field, another secret or a moved field boundary is not the page's
// offer. The vector is the page's too (nfltr web approve tests).
func TestKeyOfferMAC(t *testing.T) {
	secret := []byte("0123456789abcdef")
	o := KeyOffer{Key: "MFkwEwYH", RPID: "approve.acme.com", Origin: "https://approve.acme.com"}
	o.MAC = KeyOfferMAC(secret, o.Key, o.RPID, o.Origin)
	if got := hex.EncodeToString(o.MAC); got != wantOfferMAC {
		t.Errorf("the MAC: %s", got)
	}
	if got := KeyOfferID(secret); got != wantOfferID {
		t.Errorf("the id: %s", got)
	}
	if !o.SignedBy(secret) {
		t.Fatal("the page's own offer refused")
	}
	for what, edit := range map[string]func(*KeyOffer){
		"another key":      func(o *KeyOffer) { o.Key = "MFkwEwYI" },
		"another RP id":    func(o *KeyOffer) { o.RPID = "nfltr.xyz" },
		"another origin":   func(o *KeyOffer) { o.Origin = "https://nfltr.xyz" },
		"a moved boundary": func(o *KeyOffer) { o.Key, o.RPID = o.Key+"a", o.RPID[1:] },
		"no MAC":           func(o *KeyOffer) { o.MAC = nil },
		"a zero byte":      func(o *KeyOffer) { o.Key += "\x00"; o.MAC = KeyOfferMAC(secret, o.Key, o.RPID, o.Origin) },
	} {
		e := o
		edit(&e)
		if e.SignedBy(secret) {
			t.Errorf("%s: taken", what)
		}
	}
	if o.SignedBy([]byte("another secret..")) {
		t.Error("another secret's offer taken")
	}
}

const (
	wantOfferMAC = "a0cdba8d591a2170b1a2ae1f3eee80133dd34cd6c89935dc1a985fd9b0947f96"
	wantOfferID  = "offer-f06f8a102bd6675e62a4a80f1f3d55ca"
)
