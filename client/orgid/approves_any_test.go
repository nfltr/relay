// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"testing"

	"github.com/nfltr/relay/client/orglog"
)

// rootheld.pv AgentGrant, Grant.tla AnyApprovers (lane ADMINANY2; owner
// decision 2026-11-29): an admin the root delegated, or a machine of the
// owner, approves a grant the root named them no approver of; a member
// named for nothing still does not, nor an admin undelegated since
// (mutants admin-unchecked, owner-any-person).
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
	t.Run("a machine of the owner", func(t *testing.T) {
		g := newGrantOrg(t)
		desk, k := g.o.person(t, "desk", "", "ci") // made before people: nfltr org init --upgrade names it the owner's
		g.l.addAs(desk, "desk", OwnerPerson(g.o.orgID), []string{"ci"})
		_, err := g.o.ver.TakeLog(g.l.lines())
		check(t, err)
		if err := g.admit(t, approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, desk, k)); err != nil {
			t.Fatalf("the owner's approval refused: %v", err)
		}
	})
}
