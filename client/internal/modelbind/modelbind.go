// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package modelbind holds what every bindings test of the spec/proverif
// models shares (spec/proverif/README.md "Bindings"): the BIND ids whose
// rows wait for their code, and the check of a model's ids against a
// test's rows.
package modelbind

import (
	"fmt"
	"regexp"
	"slices"
)

// Pending lists the BIND ids a model declares whose row is not in this
// module yet: id -> where the row comes from. Every bindings test and
// client's TestEveryModelBindingHasARow exempt these ids, and each fails
// once a pending id has a row, so the list cannot go stale.
var Pending = map[string]string{
	// spec/proverif/orggroup.pv (lane ONEGROUP): group.movesig and
	// group.ou since lane ONEGROUP-C1 (org/orgpki TestOrgGroupModelBindings);
	// the pin's row comes with relay-server's mirror.
	"group.pin": "ONEGROUP-C2: relay-server org_status root pin",
	// spec/proverif/svc_access.pv (a design, lane SERVICEACCESS): the rows
	// come with its code lanes (nfltr docs/decisions/service-access-2026-11-25.md):
	// svc.hdrwho and svc.aud since lane SA2, svc.rulesig and svc.apprpol
	// since lane SA3, the grant ids since lane SA4.
	// spec/proverif/rootheld.pv (a design, lane ROOTHELD): the rows come
	// with its code lanes (nfltr docs/decisions/root-held-membership-2026-11-28.md):
	// the member log's since lane RH1 (rh.dlgroot, rh.notissuer: client/orglog
	// TestRootHeldModelBindings), the verifier's since lane RH2
	// (client/orgid TestRootHeldVerifierModelBindings).
	// spec/proverif/crossgrant.pv (a design, lane VENDORFLOW): the rows
	// come with the verifier's cross-organisation grant (nfltr
	// docs/decisions/vendor-access-2026-11-30.md, phase 2).
	"xg.vorg":      "VENDORFLOW phase 2: client/orgid cross-organisation grant",
	"xg.vmember":   "VENDORFLOW phase 2: client/orgid cross-organisation grant",
	"xg.who":       "VENDORFLOW phase 2: client/orgid cross-organisation grant",
	"xg.svc":       "VENDORFLOW phase 2: client/orgid cross-organisation grant",
	"xg.window":    "VENDORFLOW phase 2: client/orgid cross-organisation grant",
	"xg.rec":       "VENDORFLOW phase 2: client/orgid cross-organisation grant",
	"xg.signer":    "VENDORFLOW phase 2: client/orgid cross-organisation grant",
	"xg.notissuer": "VENDORFLOW phase 2: client/orgid cross-organisation grant",
}

// Check compares the BIND ids model (a model's source) declares that id
// matches (its first group), less the pending ones, with a test's rows. A
// row for a pending id is an error too: drop the id from Pending.
func Check(model []byte, id *regexp.Regexp, rows []string) error {
	return check(model, id, rows, Pending)
}

func check(model []byte, id *regexp.Regexp, rows []string, pending map[string]string) error {
	var ids []string
	for _, m := range id.FindAllSubmatch(model, -1) {
		if b := string(m[1]); pending[b] == "" && !slices.Contains(ids, b) {
			ids = append(ids, b)
		}
	}
	for _, r := range rows {
		if _, ok := pending[r]; ok {
			return fmt.Errorf("BIND:%s has a row: drop it from modelbind.Pending", r)
		}
	}
	rows = slices.Sorted(slices.Values(rows))
	slices.Sort(ids)
	if !slices.Equal(ids, rows) {
		return fmt.Errorf("BIND ids %v, rows %v: each binding of the model needs one row (or an entry in modelbind.Pending)", ids, rows)
	}
	return nil
}
