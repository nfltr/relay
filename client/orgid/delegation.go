// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The hosted issuer's delegation, the peer's side (the relay server's
// spec/HostedIssuer/HostedIssuer.tla Admits): the version's checks are
// client/orghosted's (the hosted signer on the relay runs the same);
// here a hosted certificate becomes a Checked peer and the version's rules
// the root's Policy.

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/nfltr/relay/client/orghosted"
)

// HostedVerifier is a peer's check of hosted certificates: the newest
// version it took (orghosted.Verifier), persisted in a file.
type HostedVerifier struct {
	*orghosted.Verifier
	root  *x509.Certificate
	orgID string
}

// NewHostedVerifier is the verifier of organisation root, holding the
// version persisted at path (none when the file does not exist).
func NewHostedVerifier(root *x509.Certificate, path string) (*HostedVerifier, error) {
	orgID, err := OrgIDOfRoot(root)
	if err != nil {
		return nil, err
	}
	v, err := orghosted.NewVerifier(root, orgID, path)
	if err != nil {
		return nil, err
	}
	return &HostedVerifier{Verifier: v, root: root, orgID: orgID}, nil
}

// Policy is the rules of the version held: the root's, never a stamp's
// (HostedIssuer.tla OnlyRootGrants). Nil for none.
func (v *HostedVerifier) Policy() (*Policy, error) {
	h := v.Held()
	if h == nil || len(h.Delegation.Policy) == 0 {
		return nil, nil
	}
	var sp SignedPolicy
	if err := json.Unmarshal(h.Delegation.Policy, &sp); err != nil {
		return nil, fmt.Errorf("%w: %v", orghosted.ErrDelegation, err)
	}
	p, err := VerifyPolicy(sp, v.root, v.orgID)
	return &p, err
}

// Check is the peer's check of a hosted certificate at now against the
// version held (orghosted.Verifier.Check). Until is the earlier of the
// certificate's and the version's ends.
func (v *HostedVerifier) Check(leaf *x509.Certificate, now time.Time) (Checked, error) {
	_, until, err := v.Verifier.Check(leaf, now)
	if err != nil {
		return Checked{}, err
	}
	return Checked{Name: leaf.Subject.CommonName, Groups: slices.Clone(leaf.Subject.OrganizationalUnit), MachineID: MachineID(leaf),
		Person: PersonOf(leaf), App: AppOf(leaf), Serial: leaf.SerialNumber, Until: until}, nil
}
