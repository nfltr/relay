// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// newPreLogOrg is an organisation from before the member log (v2.1.96):
// its root-signed issuer certificate names no member log.
func newPreLogOrg(t *testing.T) *testOrg {
	o := newTestOrg(t, t0)
	o.preLog = true
	o.certifyIssuer(t, t0)
	o.takeCRL(t, t0)
	return o
}

// Lane LOGMIGRATE (MemberLog.tla PreLogMode, mutant relay-no-log): a
// machine holding no member log admits by the issuer's certificate only
// when the root's issuer certificate names no member log. An organisation
// made with the log fails closed whatever the relay or the issuer says; an
// organisation from before it keeps admitting by its rules, the issuer's
// CRL still denying.
func TestPreLogOnlyUnderTheRootsWord(t *testing.T) {
	at := t0.Add(time.Minute)
	logged := newTestOrg(t, t0)
	logged.takeCRL(t, t0)
	leaf, _ := logged.person(t, "db-1", "", "db")
	if _, err := logged.ver.Check(leaf, logged.iss, Peer{}, at); !errors.Is(err, ErrNoMemberLog) {
		t.Fatalf("an organisation with a log, a machine holding none: %v, want ErrNoMemberLog", err)
	}

	o := newPreLogOrg(t)
	kiosk, _ := o.person(t, "kiosk-1", "", "web")
	id, err := o.ver.Check(kiosk, o.iss, Peer{Name: "kiosk-1", Group: "web"}, at)
	if err != nil {
		t.Fatalf("an organisation from before the log: %v", err)
	}
	if id.Name != "kiosk-1" || id.Until.After(kiosk.NotAfter) || !id.Until.After(at) {
		t.Fatalf("checked %+v", id)
	}
	if _, err := o.ver.Check(kiosk, o.iss, Peer{Group: "db"}, at); err == nil {
		t.Fatal("pre-log: a group the leaf does not name admitted")
	}
	o.revoke(kiosk)
	o.takeCRL(t, at)
	if _, err := o.ver.Check(kiosk, o.iss, Peer{}, at.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("pre-log: the issuer's CRL still denies: %v", err)
	}
}

// Lane LOGMIGRATE (mutant prelog-with-log): the log ends the pre-log rule
// for good. Once the upgraded organisation's log reaches a machine, a key
// the log does not hold is refused under the same unmarked issuer
// certificate, and a logged one is admitted by the log.
func TestPreLogEndsWithTheLog(t *testing.T) {
	at := t0.Add(time.Minute)
	o := newPreLogOrg(t)
	ana, _ := o.person(t, "ana-1", "ana@acme.com", "ci")
	rogue, _ := o.person(t, "rogue-1", "", "ci")
	if _, err := o.ver.Check(rogue, o.iss, Peer{}, at); err != nil {
		t.Fatalf("before the log: %v", err)
	}
	l := o.memberLog(t)
	l.add(ana)
	if changed, err := l.take(o.ver); err != nil || !changed {
		t.Fatalf("TakeLog: %v %v", changed, err)
	}
	if _, err := o.ver.Check(rogue, o.iss, Peer{}, at); err == nil || !strings.Contains(err.Error(), "member log does not admit") {
		t.Fatalf("after the log, a key it does not hold: %v", err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err != nil {
		t.Fatalf("after the log, a logged key: %v", err)
	}
}
