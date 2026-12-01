// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// Lane LOGMIGRATE: the issuer certificate is the root's word whether the
// organisation keeps a member log (orgid.NamesMemberLog). An organisation
// from before the log renews without it, here and remotely, until its
// issuer holds a log; from then on, and for every organisation made with
// a log, every renewal carries it and none takes it back. A request's
// member_log is under the issuer's signature: stripping it is refused.
func TestIssuerCertificateNamesTheMemberLog(t *testing.T) {
	renew := func(t *testing.T, o *org, local bool) bool {
		t.Helper()
		if local {
			if err := o.iss.RenewIssuer(o.root, o.groups, t1); err != nil {
				t.Fatal(err)
			}
			return orgid.NamesMemberLog(o.iss.Cert())
		}
		pins, err := ReadPins(slices.Clone(o.lines))
		if err != nil {
			t.Fatal(err)
		}
		req, err := o.iss.RenewalRequest(o.groups)
		if err != nil {
			t.Fatal(err)
		}
		if req.MemberLog {
			stripped := req
			stripped.MemberLog = false
			refused(t, "a request whose member_log was stripped", func() error { _, err := SignIssuerRenewal(pins, o.root, stripped, false, t1); return err }())
		}
		ans, err := SignIssuerRenewal(pins, o.root, req, false, t1)
		if err != nil {
			t.Fatal(err)
		}
		return orgid.NamesMemberLog(certOf(t, ans.Cert))
	}
	for _, local := range []bool{true, false} {
		if o := newOrg(t); !orgid.NamesMemberLog(o.iss.Cert()) || !renew(t, o, local) {
			t.Fatalf("local %v: an organisation made with the log lost the marker", local)
		}
		o := newOrg(t, WithoutMemberLog())
		if orgid.NamesMemberLog(o.iss.Cert()) || renew(t, o, local) {
			t.Fatalf("local %v: an organisation from before the log, holding none, was marked", local)
		}
		g, err := MemberLogGenesis(o.root, o.iss.OrgID(), "org", [2]crypto.PublicKey{newKey(t).Public(), newKey(t).Public()}, t0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := orglog.Parse(g); err != nil {
			t.Fatal(err)
		}
		if err := o.iss.TakeMemberLog([][]byte{g}, func([]byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if !renew(t, o, local) {
			t.Fatalf("local %v: an upgraded organisation's renewal names no member log", local)
		}
	}
}

func certOf(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
