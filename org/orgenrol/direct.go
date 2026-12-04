// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// Direct grants travel with no issuer (client/orgid direct.go): the
// requester's machine holds a drop box per request (its first, holder's,
// pull makes it one), an approver's machine appends its signed grant
// there as a member, and the requester takes it (orgid
// Identity.TakeDirectGrant). The relay can withhold a grant, never forge
// one: the serving machine checks every signature.

import (
	"context"
	"time"

	"github.com/nfltr/relay/client/mailboxclient"
)

// DirectGrantMailbox is the drop box of request id of organisation orgID.
func DirectGrantMailbox(orgID, id string) string { return "org." + orgID + ".grant." + id }

// declared is mb declaring share, as member does.
func declared(mb Mailbox, share string) Mailbox {
	switch c := mb.(type) {
	case mailboxclient.Client:
		c.Share = share
		return c
	case interface{ Declare(string) Mailbox }:
		return c.Declare(share)
	}
	return mb
}

// SendDirectGrant appends the direct grant sa (SignedAct JSON) to request
// id's drop box (the approver's machine), kept ttl (the grant's end).
func SendDirectGrant(ctx context.Context, mb Mailbox, orgID, id string, sa []byte, ttl time.Duration) error {
	_, err := declared(mb, mailboxclient.ShareMember).Append(ctx, DirectGrantMailbox(orgID, id), sa,
		mailboxclient.AppendOptions{ContentType: "application/json", TTL: ttl})
	return err
}

// DirectGrants are the grants in request id's drop box, read as its
// holder (the requester's machine: the first read makes the box its own),
// waiting up to wait for one.
func DirectGrants(ctx context.Context, mb Mailbox, orgID, id string, wait time.Duration) ([][]byte, error) {
	envs, _, err := declared(mb, mailboxclient.ShareHolder).Pull(ctx, DirectGrantMailbox(orgID, id), 0, 0, wait)
	var out [][]byte
	for _, e := range envs {
		out = append(out, e.Payload)
	}
	return out, err
}
