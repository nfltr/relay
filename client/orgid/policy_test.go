// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The agent's access rules come from the newest signed status it took,
// while that status is fresh (relay-server spec/GroupMirror.tla
// PeerTake, PeerRuleAdmits; mutants peer-rule-unsigned, peer-rule-older,
// peer-rule-no-expiry); a newer status without the rule cuts a held
// session (W_RuleRemoved).
func TestAccessRulesFromTheSignedStatus(t *testing.T) {
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web")
	cli := o.enrolDir(t, filepath.Join(d, "cli"), "cli", now, "db")
	web := load(t, filepath.Join(d, "web"))
	chain := []*x509.Certificate{cli, o.iss}
	svc := []string{"pg"}
	if _, err := web.CheckClient(chain, svc, now); err == nil || !strings.Contains(err.Error(), "no access rules") {
		t.Fatalf("no status yet: %v, want fail closed", err)
	}
	allowRules := []Rule{{Who: "group:db", Where: "group:web", Service: "pg"}}
	allow := o.policy(t, Policy{Number: 1, Rules: allowRules})
	none := o.policy(t, Policy{Number: 2})
	next := now.Add(crlLife)
	at := now.Add(-time.Minute)
	if took, err := web.TakeStatus(o.status(t, at, next, &allow), now); !took || err != nil {
		t.Fatalf("the honest status: %v %v", took, err)
	}
	until, err := web.CheckClient(chain, svc, now)
	if err != nil || until.After(next) {
		t.Fatalf("admitted by the rule: until %v, %v", until, err)
	}
	if _, err := web.CheckClient(chain, []string{"ssh"}, now); err == nil || !strings.Contains(err.Error(), "nfltr access allow") {
		t.Errorf("another service: %v, want refused naming the command", err)
	}
	// Refused: another root's status, a lapsed one, an older one.
	other := newTestOrg(t, now)
	other.orgID = o.orgID
	if _, err := web.TakeStatus(other.status(t, now, next, &none), now); err == nil {
		t.Error("a status under another root taken")
	}
	if _, err := web.TakeStatus(o.status(t, now, now.Add(-time.Second), &none), now); err == nil {
		t.Error("a lapsed status taken")
	}
	if took, _ := web.TakeStatus(o.status(t, at.Add(-time.Minute), next, &allow), now); took {
		t.Error("an older status taken")
	}
	if _, err := web.CheckClient(chain, svc, now); err != nil {
		t.Fatalf("the rule went with a refused status: %v", err)
	}
	// A held session is checked again at the newer rules (signed in the
	// same instant: the rules' number orders them) and refused; older
	// rules under a later status are not taken back.
	changed := web.Changed()
	if took, err := web.TakeStatus(o.status(t, at, next, &none), now); !took || err != nil {
		t.Fatalf("the newer rules: %v %v", took, err)
	}
	if took, _ := web.TakeStatus(o.status(t, at.Add(time.Minute), next, &allow), now); took {
		t.Error("older rules taken back under a later status")
	}
	select {
	case <-changed:
	default:
		t.Fatal("a taken status signalled no change")
	}
	if _, err := web.CheckClient(chain, svc, now); err == nil {
		t.Error("the removed rule still admits")
	}
	// Past the status's life every rule session fails closed, the
	// certificate and its CRL still good.
	soon := now.Add(10 * time.Minute)
	again := o.policy(t, Policy{Number: 3, Rules: allowRules})
	if _, err := web.TakeStatus(o.status(t, at.Add(2*time.Minute), soon, &again), now); err != nil {
		t.Fatal(err)
	}
	if until, err := web.CheckClient(chain, svc, now); err != nil || !until.Equal(soon) {
		t.Fatalf("until %v, %v: want the status's life", until, err)
	}
	if _, err := web.CheckClient(chain, svc, soon.Add(time.Second)); err == nil || !strings.Contains(err.Error(), RulesStale) {
		t.Errorf("past the status's life: %v, want the stale-rules refusal", err)
	}
}

// A status's rules admit for RulesLife from its signing, whatever its
// CRL's life: a status the relay serves again is the one held (not
// taken), an older one is refused, and without a newer one the rules end
// (relay-server spec/GroupMirror.tla PeerRuleStaleBound; mutant
// rules-crl-life).
func TestAccessRulesEndWithTheStatusAge(t *testing.T) {
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web")
	cli := o.enrolDir(t, filepath.Join(d, "cli"), "cli", now, "db")
	web := load(t, filepath.Join(d, "web"))
	chain := []*x509.Certificate{cli, o.iss}
	svc := []string{"pg"}
	allow := o.policy(t, Policy{Number: 1, Rules: []Rule{{Who: "group:db", Where: "group:web", Service: "pg"}}})
	next := now.Add(crlLife)
	at := now.Add(-10 * time.Minute) // the later status's rules end before the client certificate does
	held := o.status(t, at, next, &allow)
	if took, err := web.TakeStatus(held, now); !took || err != nil {
		t.Fatalf("the honest status: %v %v", took, err)
	}
	end := at.Add(RulesLife)
	if until, err := web.CheckClient(chain, svc, now); err != nil || !until.Equal(end) {
		t.Fatalf("until %v, %v: want the status's signing + RulesLife (%v)", until, err, end)
	}
	// The same status again, and an older one, later: neither extends it.
	later := end.Add(-time.Second)
	if took, _ := web.TakeStatus(held, later); took {
		t.Error("the status held taken again")
	}
	if took, err := web.TakeStatus(o.status(t, at.Add(-time.Minute), next, &allow), later); took || err == nil {
		t.Errorf("an older status: took %v, %v", took, err)
	}
	if _, err := web.CheckClient(chain, svc, later); err != nil {
		t.Fatalf("within RulesLife of the signing: %v", err)
	}
	if _, err := web.CheckClient(chain, svc, end); err == nil || !strings.Contains(err.Error(), "access rules are stale: the organisation issuer is unreachable or the relay is replaying an older status") {
		t.Fatalf("RulesLife after the signing, its CRL good for a day: %v, want the stale-rules refusal", err)
	}
	// A status signed more than RulesLife ago is not taken at all.
	fresh := load(t, filepath.Join(d, "web"))
	if took, err := fresh.TakeStatus(held, end); took || err == nil || !strings.Contains(err.Error(), "lapsed") {
		t.Errorf("a status past RulesLife: took %v, %v", took, err)
	}
	// A later status of the same rules carries them on.
	at2 := at.Add(5 * time.Minute)
	if took, err := web.TakeStatus(o.status(t, at2, next, &allow), end); !took || err != nil {
		t.Fatalf("a later status: %v %v", took, err)
	}
	if until, err := web.CheckClient(chain, svc, end); err != nil || !until.Equal(at2.Add(RulesLife)) {
		t.Errorf("until %v, %v: want the later status's signing + RulesLife", until, err)
	}
}

// A serving machine whose clock is two minutes ahead of or behind the
// issuer's still takes the status and admits by it, and refuses once its
// own clock is RulesLife past the signing: in true time the rules end
// within the skew of RulesLife, admitting two minutes before it and
// refused two minutes after it either way.
func TestAccessRulesLifeUnderClockSkew(t *testing.T) {
	const most = 2 * time.Minute
	for _, skew := range []time.Duration{-most, most} {
		t.Run(skew.String(), func(t *testing.T) {
			base := time.Now()
			machine := func(trueTime time.Time) time.Time { return trueTime.Add(skew) }
			o := newTestOrg(t, base)
			d := t.TempDir()
			o.enrolDir(t, filepath.Join(d, "web"), "web", base, "web")
			cli := o.enrolDir(t, filepath.Join(d, "cli"), "cli", base, "db")
			web := load(t, filepath.Join(d, "web"))
			chain := []*x509.Certificate{cli, o.iss}
			svc := []string{"pg"}
			allow := o.policy(t, Policy{Number: 1, Rules: []Rule{{Who: "group:db", Where: "group:web", Service: "pg"}}})
			// Signed ten minutes ago by the issuer's clock, so its rules
			// end before the test organisation's hour-long certificates.
			at := base.Add(-10 * time.Minute)
			end := at.Add(RulesLife)
			took := base.Add(3 * time.Minute)
			if ok, err := web.TakeStatus(o.status(t, at, base.Add(crlLife), &allow), machine(took)); !ok || err != nil {
				t.Fatalf("the status, the machine's clock %v off: %v %v", skew, ok, err)
			}
			if until, err := web.CheckClient(chain, svc, machine(took)); err != nil || !until.Equal(end) {
				t.Fatalf("until %v, %v: want %v", until, err, end)
			}
			if _, err := web.CheckClient(chain, svc, machine(end.Add(-most-time.Second))); err != nil {
				t.Fatalf("within RulesLife less the skew: %v", err)
			}
			if _, err := web.CheckClient(chain, svc, end.Add(-time.Second)); err != nil {
				t.Fatalf("a second before RulesLife by the machine's clock: %v", err)
			}
			for _, now := range []time.Time{end, machine(end.Add(most))} {
				if _, err := web.CheckClient(chain, svc, now); err == nil || !strings.Contains(err.Error(), RulesStale) {
					t.Fatalf("RulesLife after the signing by the machine's clock (%v): %v, want the stale-rules refusal", now.Sub(at), err)
				}
			}
		})
	}
}

// The warning of a status RulesWarnAge old comes once for that status,
// names both causes and the end of its rules, and a newer status clears
// it (mutants rules-warn-never, rules-warn-again).
func TestRulesStaleWarnsOnce(t *testing.T) {
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web")
	web := load(t, filepath.Join(d, "web"))
	if err := web.rules.Stale(now.Add(RulesLife)); err != nil {
		t.Fatalf("no status held: %v", err)
	}
	allow := o.policy(t, Policy{Number: 1, Rules: []Rule{{Who: "group:db", Where: "group:web", Service: "pg"}}})
	next := now.Add(crlLife)
	if took, err := web.TakeStatus(o.status(t, now, next, &allow), now); !took || err != nil {
		t.Fatal(took, err)
	}
	if err := web.rules.Stale(now.Add(RulesWarnAge - time.Second)); err != nil {
		t.Fatalf("a status younger than RulesWarnAge: %v", err)
	}
	err := web.rules.Stale(now.Add(RulesWarnAge))
	if err == nil || !strings.Contains(err.Error(), "issuer is unreachable or the relay is replaying an older status") || !strings.Contains(err.Error(), now.Add(RulesLife).UTC().Format(time.RFC3339)) {
		t.Fatalf("a status RulesWarnAge old: %v, want a warning naming both causes and the rules' end", err)
	}
	if err := web.rules.Stale(now.Add(RulesWarnAge + time.Minute)); err != nil {
		t.Fatalf("the same status again: %v, want one warning", err)
	}
	later := now.Add(RulesWarnAge + time.Minute)
	if took, err := web.TakeStatus(o.status(t, later, next, &allow), later); !took || err != nil {
		t.Fatal(took, err)
	}
	if err := web.rules.Stale(later.Add(RulesWarnAge - time.Second)); err != nil {
		t.Fatalf("after a newer status: %v", err)
	}
	if err := web.rules.Stale(later.Add(RulesWarnAge)); err == nil {
		t.Fatal("the newer status RulesWarnAge old: no warning")
	}
}

// A policy a root may sign names typed principals and places only.
func TestPolicyValid(t *testing.T) {
	ok := Policy{OrgID: "o-1", Number: 1, Rules: []Rule{{Who: "person:alice@acme.com", Where: "machine:h", Service: AnyService}}}
	if err := ok.Valid(); err != nil {
		t.Fatal(err)
	}
	for what, r := range map[string]Rule{
		"untyped who":   {Who: "ops", Where: "machine:h", Service: "pg"},
		"person place":  {Who: "group:ops", Where: "person:a@b", Service: "pg"},
		"empty service": {Who: "group:ops", Where: "machine:h"},
		"slash in name": {Who: "group:o/ps", Where: "machine:h", Service: "pg"},
		"slash service": {Who: "group:ops", Where: "machine:h", Service: "a/b"},
		"unknown kind":  {Who: "app:send", Where: "machine:h", Service: "pg"},
		"empty name":    {Who: "group:", Where: "machine:h", Service: "pg"},
	} {
		p := ok
		p.Rules = []Rule{r}
		if p.Valid() == nil {
			t.Errorf("%s: valid", what)
		}
	}
	if (Policy{OrgID: "o-1"}).Valid() == nil {
		t.Error("number 0 valid")
	}
}

// The access rules end with the root they were signed under (lane SECFIX,
// review S5; GroupMirror.tla RulesFollowRotation): after a rotation no
// rule of the old root admits, and the new root's status is taken whatever
// number the old root's holder put on its rules. A status is taken only
// from an issuer the verifier would admit: unexpired, not on the root's
// CRL of issuers.
func TestAccessRulesEndAtRootRotation(t *testing.T) {
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web")
	web := load(t, filepath.Join(d, "web"))
	rules := []Rule{{Who: "group:db", Where: "group:web", Service: "pg"}}
	planted := o.policy(t, Policy{Number: 1000, Rules: rules}) // the old root's key signs any number
	next := now.Add(crlLife)
	if took, err := web.TakeStatus(o.status(t, now.Add(-time.Minute), next, &planted), now); !took || err != nil {
		t.Fatalf("the old root's status: %v %v", took, err)
	}
	o.rotate(t, now.Add(time.Minute))
	if took, err := web.TakeRotation(o.root.Raw); !took || err != nil {
		t.Fatalf("rotation: %v %v", took, err)
	}
	if _, err := web.TakeCRL(o.crl(t, now), o.iss.Raw, now); err != nil {
		t.Fatal(err)
	}
	cli := o.logged(t, mint(t, leafTemplate(t, o.orgID, "cli", []string{"db"}, now), o.iss, newKey(t).Public(), o.issKey))
	if _, err := web.TakeGossip(o.ml.lines(), nil, o.ml.checkpoint()); err != nil { // the new root's checkpoint
		t.Fatal(err)
	}
	chain := []*x509.Certificate{cli, o.iss}
	if _, err := web.CheckClient(chain, []string{"pg"}, now); err == nil || !strings.Contains(err.Error(), "no access rules") {
		t.Fatalf("a rule of the rotated-out root: %v, want no rules", err)
	}
	fresh := o.policy(t, Policy{Number: 2, Rules: rules})
	if took, err := web.TakeStatus(o.status(t, now, next, &fresh), now); !took || err != nil {
		t.Fatalf("the new root's status after the old root's number 1000: %v %v", took, err)
	}
	if _, err := web.CheckClient(chain, []string{"pg"}, now); err != nil {
		t.Fatalf("by the new root's rule: %v", err)
	}
	// An issuer the root revoked signs no status the machine takes.
	check(t, web.ver.TakeIssuerCRL(o.issuersCRL(t, 1, now, nil, o.iss)))
	later := o.policy(t, Policy{Number: 3, Rules: rules})
	if took, err := web.TakeStatus(o.status(t, now.Add(time.Minute), next, &later), now); took || err == nil {
		t.Fatalf("a status of a revoked issuer: %v %v, want refused", took, err)
	}
}
