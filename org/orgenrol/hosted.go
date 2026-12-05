// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// Members renew through the relay (r112 HOSTEDMEMBER; the relay server's
// spec/HostedIssuer): when the organisation issuer does not answer a
// renewal, the relay's hosted signer renews the machine's certificate
// under the newest delegation the root signed, same key and names; and
// every machine follows the relay's newest delegation, so it checks a
// hosted member's certificate against it (orgid.Verifier.UseHosted).

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/nfltr/relay/client/orghosted"
	"github.com/nfltr/relay/org/orgmachine"
)

// HostedRelay is the relay's hosted signer (mailboxclient.Client's
// OrgHostedVersion and OrgHostedRenew). A Mailbox without it renews only
// through the issuer.
type HostedRelay interface {
	OrgHostedVersion(ctx context.Context, orgID string) ([]byte, error)
	OrgHostedRenew(ctx context.Context, orgID string, cert []byte) ([]byte, error)
}

// errNoHosted: the relay has no hosted signer for this organisation.
var errNoHosted = errors.New("the relay holds no delegation of this organisation")

// renewHosted renews cur, key's certificate, through the relay's hosted
// signer, and installs it (orgmachine.InstallHosted checks it).
func (k Keeper) renewHosted(ctx context.Context, cur *x509.Certificate, key ed25519.PrivateKey) error {
	hr, ok := k.Mailbox.(HostedRelay)
	if !ok {
		return errNoHosted
	}
	m := k.Machine
	sd, err := hostedVersion(ctx, hr, m.OrgID())
	if err != nil {
		return err
	}
	if _, err := m.TakeDelegation(sd); err != nil {
		return err
	}
	_ = takeStamp(ctx, k.Mailbox, m, k.Now()) // the renewal is checked under the stamp (orgid stampOK); a refused one is the check's error
	der, err := hr.OrgHostedRenew(ctx, m.OrgID(), cur.Raw)
	if err != nil {
		return err
	}
	return m.InstallHosted(der, sd, key, k.Now())
}

func hostedVersion(ctx context.Context, hr HostedRelay, orgID string) (orghosted.SignedDelegation, error) {
	b, err := hr.OrgHostedVersion(ctx, orgID)
	if err != nil {
		return orghosted.SignedDelegation{}, err
	}
	if b == nil {
		return orghosted.SignedDelegation{}, errNoHosted
	}
	var sd orghosted.SignedDelegation
	if err := json.Unmarshal(b, &sd); err != nil {
		return orghosted.SignedDelegation{}, err
	}
	return sd, nil
}

// HostedStamps is the relay's hosted signer's stamp over the issuer's CRL
// (mailboxclient.Client's OrgHostedStamp).
type HostedStamps interface {
	OrgHostedStamp(ctx context.Context, orgID string) ([]byte, error)
}

// takeStamp takes the relay's newest stamp (the relay server's
// spec/HostedIssuer/HostedRemove.tla PeerTake); none held there is no
// error (the organisation is not hosted, or the issuer has not put its
// CRL yet).
func takeStamp(ctx context.Context, mb Mailbox, m *orgmachine.Machine, now time.Time) error {
	hs, ok := mb.(HostedStamps)
	if !ok {
		return nil
	}
	b, err := hs.OrgHostedStamp(ctx, m.OrgID())
	if err != nil || b == nil {
		return err
	}
	var a orghosted.StampAnswer
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	return m.TakeStamp(a, now)
}

// followHosted takes the relay's newest delegation every interval
// (HostedIssuer.tla PeerTake: a newer one only; a refused one changes
// nothing) until ctx ends.
func followHosted(ctx context.Context, mb Mailbox, m *orgmachine.Machine, every time.Duration, log *slog.Logger) {
	hr, ok := mb.(HostedRelay)
	if !ok {
		return
	}
	for {
		if sd, err := hostedVersion(ctx, hr, m.OrgID()); err == nil {
			if _, err := m.TakeDelegation(sd); err != nil {
				log.Warn("org: the relay's delegation of the hosted issuer is refused", "error", err)
			}
			if err := takeStamp(ctx, mb, m, time.Now()); err != nil {
				log.Warn("org: the relay's stamp of the organisation's CRL is refused: hosted members are refused once the one held is a day old", "error", err)
			}
		}
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}
