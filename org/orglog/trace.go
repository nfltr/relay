// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !relaytrace

package orglog

// trace records a step of a log for spec/rootheld/TraceMemberLog.tla.
// Built only with -tags relaytrace (trace_on.go); here it compiles away.
func trace(*Log, string, *Entry) {}
