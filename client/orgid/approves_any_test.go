// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"testing"

	"github.com/nfltr/relay/client/orglog"
)

// rootheld.pv AgentGrant, Grant.tla AnyApprovers (lane ADMINANY2; owner
// decision 2026-11-29): an admin the root delegated (the owner's own
// machine is one) approves a grant the root named them no approver of; a
// member named for nothing still does not, nor an admin undelegated
// since, nor a server the log files under the owner (mutant
// admin-unchecked).
//
// rootheld.pv's owner-any-person would have let every server of the owner
// approve: row 16 of the moat smoke (db-1 approves nothing) forbids it.
func TestAdminOrOwnerApprovesAny(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(g *grantOrg, l *memberLog, key, id string)
		ok    bool
	}{
		{"a member named for nothing", func(*grantOrg, *memberLog, string, string) {}, false},
		{"an admin the root delegated", func(g *grantOrg, l *memberLog, key, id string) {
			l.sign(g.o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "carol@acme.com", Machine: "carol-1"})
		}, true},
		{"an admin undelegated since", func(g *grantOrg, l *memberLog, key, id string) {
			l.sign(g.o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "carol@acme.com", Machine: "carol-1"})
			l.sign(g.o.rootKey, orglog.OpUndelegate, orglog.Undelegate{Key: id})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGrantOrg(t)
			carol, k := g.o.person(t, "carol-1", "carol@acme.com", "ci")
			g.l.add(carol)
			key, err := orglog.EncodeKey(carol.PublicKey)
			check(t, err)
			id, err := orglog.KeyID(carol.PublicKey)
			check(t, err)
			tc.setup(g, g.l, key, id)
			_, err = g.o.ver.TakeLog(g.l.lines())
			check(t, err)
			err = g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, carol, k))
			if (err == nil) != tc.ok {
				t.Fatalf("admitted %v (%v), want %v", err == nil, err, tc.ok)
			}
		})
	}
	for _, admin := range []bool{false, true} {
		t.Run(map[bool]string{false: "a server of the owner", true: "the owner's own machine, an admin"}[admin], func(t *testing.T) {
			g := newGrantOrg(t)
			desk, k := g.o.person(t, "desk", "", "ci") // made before people: org init --upgrade files it under the owner
			g.l.addAs(desk, "desk", "owner@"+Domain(g.o.orgID), []string{"ci"})
			if admin {
				key, err := orglog.EncodeKey(desk.PublicKey)
				check(t, err)
				g.l.sign(g.o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "owner@" + Domain(g.o.orgID), Machine: "desk"})
			}
			_, err := g.o.ver.TakeLog(g.l.lines())
			check(t, err)
			err = g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, desk, k))
			if (err == nil) != admin {
				t.Fatalf("admitted %v (%v), want %v", err == nil, err, admin)
			}
		})
	}
}
