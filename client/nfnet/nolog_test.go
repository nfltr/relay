// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/relay/client/agent"
	"github.com/nfltr/relay/client/orgid"
)

// TestOrgDialWithNoMemberLogNamesTheFix (lane RH6): machines of an
// organisation made before the member log hold none; the dialler's error
// (its own check refuses the server: the code is unchanged) names the fix,
// orgid.StartLogCommand.
func TestOrgDialWithNoMemberLogNamesTheFix(t *testing.T) {
	o := newTestOrg(t)
	o.machine(t, "web", "web")
	o.machine(t, "cli", "db")
	var ids []*orgid.Identity
	for _, d := range o.dirs {
		for _, f := range []string{orgid.LogFile, orgid.CheckpointFile} {
			ok(os.Remove(filepath.Join(d, f)))
		}
		ids = append(ids, must(orgid.Load(d)))
	}
	o.allowDB(ids[0], "web")
	raw, done := orgServer(t, ids[0], agent.MachineALPN("web", "pg"))
	err := echo(orgClient(raw, "web/pg", ids[1], done))
	if err == nil || !strings.Contains(err.Error(), orgid.StartLogCommand) {
		t.Fatalf("dial with no member log: %v; want %q named", err, orgid.StartLogCommand)
	}
}
