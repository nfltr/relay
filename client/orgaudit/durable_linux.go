// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgaudit

import "syscall"

// durableWrites: on Linux the log is opened O_DSYNC, so a line's write
// returns once its bytes and the file's new size are on the disk: one
// system call where a write and an fsync were two (BenchmarkAuditOpen on
// the Linux CI VM, lane CATOPEN3; spec/AuditLog.tla OpenLine is still one
// durable step).
const durableWrites = syscall.O_DSYNC
