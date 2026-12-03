// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/relay/org/orgpki"
)

// A passkey offered for enrolment reaches the root's machine through the
// issuer's drop box by the id both derive from the enrol link's secret
// (nfltr docs/design/phone-approve.md "Enrol"): the issuer hands it on
// unchanged and vouches for nothing; an offer that is no key offer is
// refused; no offer, no answer.
func TestKeyOfferReachesItsWaiter(t *testing.T) {
	f := newFleet(t)
	o := orgpki.KeyOffer{Key: "MFkw", RPID: "approve.acme.com", Origin: "https://approve.acme.com", MAC: bytes.Repeat([]byte{7}, 32)}
	got := make(chan orgpki.KeyOffer, 1)
	go func() {
		k, err := AwaitKeyOffer(f.ctx, f.relay, f.org.id, "offer-1", hang)
		if err != nil {
			t.Error(err)
		}
		got <- k
	}()
	if err := OfferKey(f.ctx, f.relay, f.org.id, "offer-1", o, hang); err != nil {
		t.Fatal(err)
	}
	if k := <-got; k.Key != o.Key || k.RPID != o.RPID || k.Origin != o.Origin || !bytes.Equal(k.MAC, o.MAC) {
		t.Fatalf("the offer the waiter read: %+v", k)
	}
	bad := o
	bad.MAC = []byte{1}
	if err := OfferKey(f.ctx, f.relay, f.org.id, "offer-2", bad, hang); !errors.Is(err, ErrIssuerRefused) {
		t.Errorf("an offer with no MAC: %v", err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, time.Second)
	defer cancel()
	if _, err := AwaitKeyOffer(ctx, f.relay, f.org.id, "offer-3", 50*time.Millisecond); err == nil {
		t.Error("an offer nobody made was read")
	}
}
