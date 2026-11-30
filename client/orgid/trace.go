// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !enroltrace

package orgid

import "time"

// traceLine records one step of a verifier
// (spec/enrol/README.md "Traces"): the line's fields as TraceEnrol.tla
// reads them. Built only with -tags enroltrace (trace_on.go); here it
// compiles away.
func traceLine(map[string]any) {}

// traceID names a verifier in its trace lines (trace_on.go).
func traceID(any) string { return "" }

// traceCarry records a CRL message's take through a carrier (via:
// "mailbox", the push; "copy", the relay's copy) for
// spec/enrol/TraceCrlCarriers.tla (README "Traces"); built only with
// -tags enroltrace.
func traceCarry(string, any, []byte, time.Time, bool, error) {}

// grantTrace records one step of the grant check for
// spec/grant/TraceGrant.tla (scripts/spec-grant.sh traces, GRANTTRACE);
// built only with -tags enroltrace.
func grantTrace(map[string]any) {}

// xgTrace records one cross-organisation admission check for
// spec/crossgrant/TraceCrossGrant.tla (XGTRACE); built only with -tags
// enroltrace.
func xgTrace(xgFacts) {}
