// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package orgaudit

// durableWrites: none; each line's write is followed by Sync (on macOS
// F_FULLFSYNC, which O_DSYNC there is not).
const durableWrites = 0
