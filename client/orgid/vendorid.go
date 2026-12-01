// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nfltr/relay/client/orglog"
)

// VendorOrgID is the organisation id (o-..., the id nfltr org status
// prints and the relay's mailboxes name) of the organisation whose member
// log's genesis entry is genesis, checked to be the entry whose id is vorg
// (a cross-organisation grant's VOrg): the id is the hash of that entry's
// root key (org/orgpki OrgID), so the genesis id a grant pins names
// exactly one organisation id. A vendor's request carries the line; the
// customer's issuer and the approver's machine show the id it names.
func VendorOrgID(genesis []byte, vorg string) (string, error) {
	e, err := orglog.Parse(genesis)
	if err != nil {
		return "", err
	}
	if e.Op != orglog.OpGenesis || e.ID() != vorg {
		return "", fmt.Errorf("org: not the genesis entry of organisation log %s", vorg)
	}
	var g orglog.Genesis
	if err := json.Unmarshal(e.Body, &g); err != nil {
		return "", fmt.Errorf("org: the genesis entry: %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(g.Root)
	if err != nil {
		return "", fmt.Errorf("org: the genesis entry's root: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", fmt.Errorf("org: the genesis entry's root: %w", err)
	}
	if der, err = x509.MarshalPKIXPublicKey(pub); err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return "o-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])), nil
}
