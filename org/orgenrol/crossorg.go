// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/org/orgpki"
)

// TrustOrg is Trust of another organisation by its id alone (a vendor's
// engineer reaching a customer's machine on a cross-organisation grant): the id is the hash of
// the organisation's root key (orgpki.OrgID), so the root the relay holds
// for it is taken only when it hashes to orgID, as an SSH host key is on
// first use (RFC 4251 4.1). A rotated root is refused: its key no longer
// hashes to the id. The verifier is made from the root and the issuer's
// CRL, the two things the relay gives an account that is not the
// organisation's, and never reads its member log (orgid.Verifier.Foreign).
func TrustOrg(ctx context.Context, mb Mailbox, orgID string, wait time.Duration, now func() time.Time) (*orgid.Verifier, error) {
	data, err := latest(ctx, member(mb), orgpki.RootMailbox(orgID), min(pollWait, wait))
	if err == nil && data == nil {
		err = errNoMessage
	}
	if err != nil {
		return nil, fmt.Errorf("organisation %s's root: %w", orgID, err)
	}
	var rm orgpki.RootMessage
	if err := json.Unmarshal(data, &rm); err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(rm.Root)
	if err != nil {
		return nil, err
	}
	rec, err := x509.ParseCertificate(rm.Recovery)
	if err != nil {
		return nil, err
	}
	if id, err := orgpki.OrgID(root.PublicKey); err != nil || id != orgID {
		return nil, fmt.Errorf("the relay's root for organisation %s is not the key that id names (a rotated root is not followed across organisations yet)", orgID)
	}
	ver, _, _, _, err := trust(ctx, mb, orgID, Pins{Root: orgid.Fingerprint(root), Recovery: orgid.Fingerprint(rec)}, time.Time{}, wait, now)
	if err != nil {
		return nil, err
	}
	ver.Foreign()
	return ver, nil
}

// crossPoll is one long-poll of another organisation's answers to this
// one. Short: the issuer makes that mailbox with its first answer, and
// until it exists the relay serves the read in this machine's own
// account, where nothing arrives (it tells a caller nothing of an
// organisation's mailboxes that an unknown id would not).
const crossPoll = time.Second

// SendCrossGrant is SendGrant of this machine's request to orgID, another
// organisation, as a machine of organisation vendorID (orgid.VendorOrgID
// of its member log): the request goes on orgID's enrol drop box, the one
// mailbox of it another account appends to, and its answer is read in
// orgpki.VendorAnswersMailbox(orgID, vendorID), the one this
// organisation's account reads.
func SendCrossGrant(ctx context.Context, mb Mailbox, orgID, vendorID string, g orgpki.GrantRequest, wait time.Duration) (orgpki.GrantAnswer, error) {
	a, err := exchangeIn(ctx, mb, orgID, orgpki.VendorAnswersMailbox(orgID, vendorID), crossPoll, orgpki.Request{ID: randomID(), Grant: &g}, wait)
	if err != nil {
		return orgpki.GrantAnswer{}, err
	}
	if a.Grant == nil {
		return orgpki.GrantAnswer{}, fmt.Errorf("the issuer's answer names no grant act")
	}
	return *a.Grant, nil
}

// CrossGrants are the grants orgID's issuer signed for organisation
// vendorID's requests and holds in its answers to it
// (orgpki.VendorAnswersMailbox), with the issuer certificate beside the
// newest: what orgid.Identity.TakeCrossOrg takes (it checks both under
// orgID's root). None yet is no error. The organisation's status, which
// lists every vendor's grants and its people, is not read.
func CrossGrants(ctx context.Context, mb Mailbox, orgID, vendorID string) (issuer *x509.Certificate, grants []*x509.Certificate, err error) {
	var cursor uint64
	for {
		envs, _, err := member(mb).Pull(ctx, orgpki.VendorAnswersMailbox(orgID, vendorID), cursor, 0, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("organisation %s's answers to organisation %s: %w", orgID, vendorID, err)
		}
		if len(envs) == 0 {
			return issuer, grants, nil
		}
		for _, e := range envs {
			cursor = e.Seq
			var a orgpki.Answer
			if json.Unmarshal(e.Payload, &a) != nil || a.Cert == nil {
				continue
			}
			g, gerr := x509.ParseCertificate(a.Cert)
			iss, ierr := x509.ParseCertificate(a.Issuer)
			if gerr != nil || ierr != nil {
				continue
			}
			issuer, grants = iss, append(grants, g)
		}
	}
}

// CrossDenied are the ids of organisation vendorID's requests that
// orgID's approvers denied, as orgID's issuer's answers to vendorID still
// hold them (an answer is kept an hour): what tells a vendor's machine
// that a request of its organisation will get no grant. None is no error.
func CrossDenied(ctx context.Context, mb Mailbox, orgID, vendorID string) ([]string, error) {
	var ids []string
	var cursor uint64
	for {
		envs, _, err := member(mb).Pull(ctx, orgpki.VendorAnswersMailbox(orgID, vendorID), cursor, 0, 0)
		if err != nil {
			return nil, fmt.Errorf("organisation %s's answers to organisation %s: %w", orgID, vendorID, err)
		}
		if len(envs) == 0 {
			return ids, nil
		}
		for _, e := range envs {
			cursor = e.Seq
			var a orgpki.Answer
			if json.Unmarshal(e.Payload, &a) == nil && a.Grant != nil && a.Grant.Denied && a.Grant.Request != "" {
				ids = append(ids, a.Grant.Request)
			}
		}
	}
}

// CrossRequest is a request of another organisation's machine read in an
// organisation's request drop box (CrossRequests): Stamp is the
// organisation the relay stamped its envelope with (orgpki.OrgSenderPrefix),
// Request the request as the issuer would list it (orgpki.CrossAskOf).
type CrossRequest struct {
	Stamp   string
	Request orgpki.StatusGrantRequest
}

// CrossRequests are the requests of other organisations' machines in
// orgID's request drop box (orgpki.EnrolMailbox), as one of orgID's
// approvers reads them while no issuer lists them in the status (the
// issuer off): the relay admits that pull to the machines its latest
// verified status names approvers (the relay model Reach.tla
// ApproverRead). The whole box is read and never acknowledged: it stays
// the issuer's, which alone takes from it. Envelopes of this account
// and requests whose signature does not verify are passed over. The
// stamp is the relay's word: the caller checks it against Request.VID
// before it signs anything.
func CrossRequests(ctx context.Context, mb Mailbox, orgID string) ([]CrossRequest, error) {
	mb = declared(mb, "") // a drop box: read undeclared, as the issuer reads it
	now := time.Now()
	var out []CrossRequest
	var cursor uint64
	for {
		envs, _, err := mb.Pull(ctx, orgpki.EnrolMailbox(orgID), cursor, 0, 0)
		if err != nil {
			return nil, fmt.Errorf("organisation %s's request box: %w", orgID, err)
		}
		if len(envs) == 0 {
			return out, nil
		}
		for _, e := range envs {
			cursor = e.Seq
			var req orgpki.Request
			stamp := stampedOrg(e.Sender)
			if stamp == "" || json.Unmarshal(e.Payload, &req) != nil || req.Grant == nil {
				continue
			}
			if r, err := orgpki.CrossAskOf(orgID, *req.Grant, now); err == nil {
				out = append(out, CrossRequest{Stamp: stamp, Request: r})
			}
		}
	}
}
