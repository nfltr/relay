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
// engineer reaching a customer's machine on a cross-organisation grant;
// nfltr docs/decisions/vendor-access-2026-11-30.md): the id is the hash of
// the organisation's root key (orgpki.OrgID), so the root the relay holds
// for it is taken only when it hashes to orgID, as an SSH host key is on
// first use (RFC 4251 4.1). A rotated root is refused: its key no longer
// hashes to the id.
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
	return Trust(ctx, mb, orgID, Pins{Root: orgid.Fingerprint(root), Recovery: orgid.Fingerprint(rec)}, wait, now)
}
