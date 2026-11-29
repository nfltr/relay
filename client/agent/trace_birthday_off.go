// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !relaytrace

package agent

import "net/netip"

type birthdayTrace struct{}

func traceBirthday([]byte, string, netip.Addr) birthdayTrace { return birthdayTrace{} }

func (birthdayTrace) start([]int)                 {}
func (birthdayTrace) spray(string, int, int, int) {}
func (birthdayTrace) tick()                       {}
func (birthdayTrace) arrive(int)                  {}
func (birthdayTrace) learn(int)                   {}
func (birthdayTrace) win(int)                     {}
func (birthdayTrace) closeAux(int)                {}
func (birthdayTrace) ret()                        {}
func (birthdayTrace) end()                        {}
