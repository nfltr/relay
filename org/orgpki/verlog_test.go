// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/relay/client/orgid"
	"github.com/nfltr/relay/client/orglog"
)

// verLog is the member log a test's verifier holds when the issuer
// sequences none (its token enrolments): the test's root signs what each
// leaf names (lane RH3: a machine without a log admits no one).
type verLog struct {
	log *orglog.Log
	org string
}

// admit has the root log leaf's key with its name, person (the owner's for
// a machine of none) and groups, and the verifier take the log.
func (o *org) admit(t *testing.T, c *x509.Certificate) {
	t.Helper()
	if o.ver == nil {
		return
	}
	if o.vlog == nil {
		g, err := MemberLogGenesis(o.root, o.iss.OrgID(), "org", [2]crypto.PublicKey{newKey(t).Public(), newKey(t).Public()}, t0)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := orglog.Parse(g)
		o.vlog = &verLog{log: orglog.New(e.ID()), org: e.ID()}
		if err := o.vlog.log.Merge(g); err != nil {
			t.Fatal(err)
		}
	}
	person := orgid.PersonOf(c)
	if person == "" {
		person = "owner@example.com"
	}
	st := o.vlog.log.State()
	if _, ok := st.Persons[person]; !ok {
		o.vlog.sign(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: person})
	}
	key := keyID(t, c.PublicKey)
	m, held := st.Machines[key]
	switch {
	case held && !st.Removed[key] && slices.Equal(m.Groups, c.Subject.OrganizationalUnit):
	case held && !st.Removed[key]:
		o.vlog.sign(t, o.root, orglog.OpMachineMove, orglog.MachineMove{Key: key, Groups: append([]string{}, c.Subject.OrganizationalUnit...)})
	case !held:
		for k, m := range st.Machines { // a name enrolled again under a new key: the old leaves first
			if m.Machine == c.Subject.CommonName && !st.Removed[k] {
				o.vlog.sign(t, o.root, orglog.OpMachineRemove, orglog.MachineRemove{Key: k})
			}
		}
		o.vlog.sign(t, o.root, orglog.OpMachineAdd, orglog.MachineAdd{Key: encKey(t, c.PublicKey), Machine: c.Subject.CommonName, Person: person, Groups: append([]string{}, c.Subject.OrganizationalUnit...)})
	}
	if _, err := o.ver.TakeLog(o.vlog.log.Lines()); err != nil {
		t.Fatal(err)
	}
	o.vlog.checkpoint(t, o.ver, o.root)
}

// checkpoint gives v the root's checkpoint of l's head, signed an hour
// before the test runs (lane CHECKPOINT: a machine with none admits no one).
func (l *verLog) checkpoint(t *testing.T, v *orgid.Verifier, root crypto.Signer) {
	t.Helper()
	line, err := orglog.SignCheckpoint(root, orglog.NewCheckpoint(l.log, nil, time.Now().Add(-time.Hour).Truncate(time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.TakeCheckpoint(line, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func (l *verLog) sign(t *testing.T, s crypto.Signer, op string, body any) {
	t.Helper()
	h, n := l.log.Head()
	line, err := SignLogEntry(s, l.org, h, n, op, body, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.log.Append(line, t0); err != nil {
		t.Fatalf("%s: %v", op, err)
	}
}
