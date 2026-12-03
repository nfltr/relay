// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

// The dialling client's bindings of spec/proverif/e2ee_tcp.pv, through
// the Conn's organisation TLS (the client's half: client/agent's
// TestServiceModelBindings holds the agent's, client/orgid's
// TestE2EETCPModelBindingsGroupDialClient the group check itself).
// `make spec-bindings`.

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/nfltr/relay/client/agent"
	"github.com/nfltr/relay/client/orggossip"
	"github.com/nfltr/relay/client/orgid"
)

var dialBindings = map[string]func(t *testing.T){
	// A session is bound to the service dialled (mutant
	// client-no-alpn-check): a server of the named machine that does not
	// negotiate it (the relay routed web/pg to web's vault), or negotiates
	// none, is refused.
	"org.service": func(t *testing.T) {
		o := newTestOrg(t)
		web, cli := o.machine(t, "web", "web"), o.machine(t, "cli", "db")
		raw, done := orgServer(t, web, agent.MachineALPN("web", "pg"))
		if err := echo(orgClient(raw, webPG, cli, done)); err != nil {
			t.Fatalf("web/pg: %v", err)
		}
		raw, done = orgServer(t, web, agent.MachineALPN("web", "vault"))
		if err := echo(orgClient(raw, webPG, cli, done)); err == nil {
			t.Error("web/pg reached web's vault")
		}
		raw, done = orgServer(t, web)
		if err := echo(orgClient(raw, webPG, cli, done)); err == nil {
			t.Error("web/pg reached a server that negotiated no service")
		}
	},
	// A group dial (pg@db) reaches any machine of group db that negotiates
	// pg@db, whatever its name, and no machine outside db even when it
	// takes the protocol (mutant group-dial-no-group-check); the refused
	// machine is named for the next pick's exclude (retryGroup).
	"org.group": func(t *testing.T) {
		o := newTestOrg(t)
		ms := map[string]*orgid.Identity{"web-1": o.machine(t, "web-1", "db"), "web-2": o.machine(t, "web-2", "web", "db"), "eve": o.machine(t, "eve", "web")}
		cli := o.machine(t, "cli", "db")
		for _, srv := range []string{"web-1", "web-2"} {
			raw, done := orgServer(t, ms[srv], agent.GroupALPN("pg", "db"))
			if err := echo(orgClient(raw, Target{Kind: GroupTarget, Service: "pg", Group: "db"}, cli, done)); err != nil {
				t.Errorf("pg@db to %s: %v", srv, err)
			}
		}
		raw, done := orgServer(t, ms["eve"], agent.GroupALPN("pg", "db"))
		c := orgClient(raw, Target{Kind: GroupTarget, Service: "pg", Group: "db"}, cli, done)
		if err := echo(c); err == nil || c.refusedPeer() != "eve" {
			t.Errorf("pg@db to eve, outside db: %v, refused %q; want refused, naming eve", err, c.refusedPeer())
		}
		raw, done = orgServer(t, ms["web-1"], agent.GroupALPN("vault", "db"))
		if err := echo(orgClient(raw, Target{Kind: GroupTarget, Service: "pg", Group: "db"}, cli, done)); err == nil {
			t.Error("pg@db reached a server negotiating vault@db")
		}
	},
	// An open by name, <where>/<service> (OClient, queries 44-46): the
	// client offers the machine form and the group form and checks the
	// server by the one negotiated, the machine named where or a machine
	// whose OU holds where; the grant follows the form. Only a server
	// refused under the group form is named for the next pick's exclude
	// (mutants open-client-no-name-check, open-client-no-group-check:
	// either check gone, eve passes).
	"org.open": func(t *testing.T) {
		o := newTestOrg(t)
		web, db1, eve := o.machine(t, "web", "web"), o.machine(t, "db-1", "db"), o.machine(t, "eve", "web")
		cli := o.machine(t, "cli", "db")
		for _, tc := range []struct {
			name, where string
			srv         *orgid.Identity
			proto       string
			ok          bool
			peer        string
		}{
			{"web/pg, the machine", "web", web, agent.MachineALPN("web", "pg"), true, ""},
			{"web/pg, the machine, head exchange", "web", web, agent.MachineALPN("web", "pg") + orggossip.GossipALPNSuffix, true, ""},
			{"db/pg, a machine of the group", "db", db1, agent.GroupALPN("pg", "db"), true, ""},
			{"web/pg, eve as the machine", "web", eve, agent.MachineALPN("web", "pg"), false, ""},
			{"db/pg, eve as a machine of the group", "db", eve, agent.GroupALPN("pg", "db"), false, "eve"},
			{"db/pg, db-1 as a machine named db", "db", db1, agent.MachineALPN("db", "pg"), false, ""},
			{"web/pg, web's vault", "web", web, agent.MachineALPN("web", "vault"), false, ""},
			{"web/pg, no service", "web", web, "", false, ""},
		} {
			var protos []string
			if tc.proto != "" {
				protos = []string{tc.proto}
			}
			raw, done := orgServer(t, tc.srv, protos...)
			c := nameClient(raw, tc.where, "pg", cli, done)
			if err := echo(c); (err == nil) != tc.ok || c.refusedPeer() != tc.peer {
				t.Errorf("%s: %v, refused %q; want ok %v, refused %q", tc.name, err, c.refusedPeer(), tc.ok, tc.peer)
			}
		}
	},
}

// nameClient is a Conn of org's TLS client to the name where/service on
// raw.
func nameClient(raw net.Conn, where, service string, org *orgid.Identity, done <-chan struct{}) *Conn {
	t := Target{Kind: NameTarget, Where: where, Service: service}
	c := &Conn{target: t}
	c.useOrgTLS(raw, t, org, done)
	return c
}

// TestE2EETCPModelBindingsDialClient runs every row; each is a BIND id of
// the model.
func TestE2EETCPModelBindingsDialClient(t *testing.T) {
	src, err := os.ReadFile("../../spec/proverif/e2ee_tcp.pv")
	if err != nil {
		t.Fatal(err)
	}
	for id, row := range dialBindings {
		if !strings.Contains(string(src), "BIND:"+id+" ") {
			t.Errorf("e2ee_tcp.pv declares no BIND:%s", id)
		}
		t.Run(id, row)
	}
}
