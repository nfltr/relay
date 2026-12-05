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
	"crypto/x509"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/org/orgpki"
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

// SendCrossDirect puts the direct grant sa (SignedAct JSON) answering
// request id of organisation vendorID in orgpki.VendorGrantMailbox, a
// broadcast this machine (an approver's, of orgID) holds, with issuer
// (DER) beside it, kept ttl (the grant's end): the vendor's machine reads
// it there (CrossDirect) with no issuer of either organisation running.
func SendCrossDirect(ctx context.Context, mb Mailbox, orgID, vendorID, id string, sa, issuer []byte, ttl time.Duration) error {
	data, err := json.Marshal(orgpki.Answer{ID: id, Issuer: issuer, Direct: sa})
	if err != nil {
		return err
	}
	_, err = declared(mb, mailboxclient.ShareHolder).Append(ctx, orgpki.VendorGrantMailbox(orgID, vendorID, id), data,
		mailboxclient.AppendOptions{ContentType: "application/json", TTL: ttl})
	return err
}

// CrossDirect are the direct grants in request id's VendorGrantMailbox of
// orgID (this machine's organisation is vendorID), with the issuer
// certificate beside the newest: what orgid.Identity.TakeDirectGrant and
// TakeCrossOrg take (the serving machine checks every signature). None
// yet is no error.
func CrossDirect(ctx context.Context, mb Mailbox, orgID, vendorID, id string) (issuer *x509.Certificate, grants [][]byte, err error) {
	envs, _, err := member(mb).Pull(ctx, orgpki.VendorGrantMailbox(orgID, vendorID, id), 0, 0, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("organisation %s's grant of request %s: %w", orgID, id, err)
	}
	for _, e := range envs {
		var a orgpki.Answer
		if json.Unmarshal(e.Payload, &a) != nil || a.Direct == nil {
			continue
		}
		if iss, err := x509.ParseCertificate(a.Issuer); err == nil {
			issuer = iss
		}
		grants = append(grants, a.Direct)
	}
	return issuer, grants, nil
}

// RevokeTTL is how long the relay keeps an approver's revokes
// (PublishRevokes): its longest (a message lives at most 7 days there),
// past the end of every cross-organisation grant (at most 7 days after its signing: spec/crossgrant MaxLife); each
// new revoke publishes them all again.
const RevokeTTL = 7 * 24 * time.Hour

// PublishRevokes puts rm, the revokes key (this machine's organisation
// key) signed, in orgid.RevokeMailbox(orgID, key), a broadcast this
// machine holds, replacing the ones it put there before: every serving
// machine holding a grant key signed reads it and ends that grant's
// sessions with no issuer running (orgid.Follow, Keeper).
func PublishRevokes(ctx context.Context, mb Mailbox, orgID, key string, rm orgid.RevokeMessage) error {
	data, err := json.Marshal(rm)
	if err != nil {
		return err
	}
	_, err = declared(mb, mailboxclient.ShareHolder).Append(ctx, orgid.RevokeMailbox(orgID, key), data,
		mailboxclient.AppendOptions{ReplaceKey: "current", ContentType: "application/json", TTL: RevokeTTL})
	return err
}
