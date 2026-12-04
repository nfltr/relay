// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// A machine's certificate file (CertFile) is PEM: the leaf's CERTIFICATE
// block, then one chain element tagged by its PEM label (RFC 7468), then
// other blocks (the SSH host certificate). CERTIFICATE is the issuer's
// certificate, the form of every file before the hosted issuer, read as
// before; DelegationBlock a root-signed delegation (the relay server's
// spec/HostedIssuer/README.md, Chain format). TLS presents only the
// CERTIFICATE blocks (crypto/tls X509KeyPair skips the others): a hosted
// member presents its leaf alone, and a peer without UseHosted, finding no
// issuer, refuses it.

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/nfltr/relay/client/orghosted"
)

// DelegationBlock is the PEM label of a root-signed delegation
// (orghosted.SignedDelegation, JSON) as a certificate file's chain element.
const DelegationBlock = "NFLTR ORG DELEGATION"

// Chain is a certificate file's chain element: an issuer's certificate or
// a root-signed delegation, exactly one of them.
type Chain struct {
	Issuer     *x509.Certificate
	Delegation *orghosted.SignedDelegation
}

// ParseChain is the leaf and the chain element of a certificate file;
// other blocks are skipped. A file with no leaf, or other than one chain
// element, is refused.
func ParseChain(file []byte) (*x509.Certificate, Chain, error) {
	var leaf *x509.Certificate
	var ch Chain
	n := 0
	for b, rest := pem.Decode(file); b != nil; b, rest = pem.Decode(rest) {
		switch b.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, Chain{}, err
			}
			if leaf == nil {
				leaf = c
				continue
			}
			ch.Issuer, n = c, n+1
		case DelegationBlock:
			var sd orghosted.SignedDelegation
			if err := json.Unmarshal(b.Bytes, &sd); err != nil {
				return nil, Chain{}, fmt.Errorf("%s block: %w", DelegationBlock, err)
			}
			ch.Delegation, n = &sd, n+1
		}
	}
	switch {
	case leaf == nil:
		return nil, Chain{}, errors.New("the certificate file holds no certificate")
	case n != 1:
		return nil, Chain{}, fmt.Errorf("the certificate file holds %d chain elements after its certificate, want one (an issuer's certificate or a delegation)", n)
	}
	return leaf, ch, nil
}

// PEM is c's block, written after the leaf's.
func (c Chain) PEM() ([]byte, error) {
	switch {
	case (c.Issuer == nil) == (c.Delegation == nil):
		return nil, errors.New("a chain element is an issuer's certificate or a delegation, exactly one")
	case c.Issuer != nil:
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Issuer.Raw}), nil
	}
	b, err := json.Marshal(c.Delegation)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: DelegationBlock, Bytes: b}), nil
}
