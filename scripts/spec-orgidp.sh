#!/bin/sh
# Copyright 2026 nfltr
# SPDX-License-Identifier: Apache-2.0
# spec-orgidp.sh ci|coverage|mutants|witnesses: the TLA+ model of an
# organisation's default sign-in rule (spec/orgidp/README.md).
#   coverage  TLC on OrgIdP.cfg with -coverage 1: every invariant; fails on
#             an action never taken.
#   mutants   each line of spec/orgidp/mutants.txt must be caught.
#   witnesses each Witness* of spec/orgidp/witnesses.txt must be violated.
#   ci        all three (make spec-orgidp-ci).
# TLC_WORKERS (default 2) caps TLC's threads. Java and tla2tools.jar come
# from scripts/fetch-tla.sh.
set -eu
cd "$(dirname "$0")/.."
tools=$(scripts/fetch-tla.sh)
java=$(echo "$tools" | sed -n 1p)
jar=$(echo "$tools" | sed -n 2p)
work=$(mktemp -d)
cicache=$PWD/scripts/cicache.sh
CICACHE_STAGE=$("$cicache" begin || true)
export CICACHE_STAGE
trap 'st=$?; "$cicache" end "$CICACHE_STAGE" $st || st=1; rm -rf "$work"; exit $st' EXIT
dir=spec/orgidp

tlc() {
	cfg_=$1
	shift
	(cd $dir && "$cicache" tlc -- "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers "${TLC_WORKERS:-2}" \
		-noGenerateSpecTE -deadlock -metadir "$work/states-$(basename "$cfg_")" -config "$cfg_" "$@" OrgIdP.tla)
}

# consts: OrgIdP.cfg's constants but Mutant.
consts() { sed -n '/^CONSTANTS/,/^SPECIFICATION/p' $dir/OrgIdP.cfg | grep -v -e Mutant -e '^SPECIFICATION'; }

coverage() {
	if ! tlc OrgIdP.cfg -coverage 1 >"$work/cov.out" 2>&1; then
		tail -40 "$work/cov.out"
		echo "OrgIdP.cfg: FAILED"
		return 1
	fi
	echo "OrgIdP.cfg: ok ($(grep -m1 'distinct states found, 0 states left' "$work/cov.out" | sed 's/.* generated, //; s/, 0 states left.*//'))"
	never=$(grep -E '^<[A-Za-z]+(\(.*\))? line.*>: 0(:[0-9]+)?$' "$work/cov.out" || true)
	if [ -n "$never" ]; then
		echo "coverage: no behaviour takes $never"
		return 1
	fi
}

mutants() {
	: >"$work/fails"
	grep -v '^#' $dir/mutants.txt | while read -r m p; do
		[ -n "$m" ] || continue
		{ consts; printf '    Mutant = "%s"\nSPECIFICATION Spec\nINVARIANTS\n    TypeOK\n    %s\n' "$m" "$p"; } >"$work/X-$m-$p.cfg"
		tlc "$work/X-$m-$p.cfg" >"$work/x.out" 2>&1 || true
		if grep -q "^Error: Invariant $p is violated" "$work/x.out"; then
			echo "$m: caught by $p ($(grep -c '^State [0-9]*:' "$work/x.out") states deep)"
		else
			echo "$m: NOT caught by $p"
			grep -m3 -E '^Error' "$work/x.out" || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}

witnesses() {
	: >"$work/fails"
	for p in $(sed -n 's/^\(Witness[A-Za-z]*\) ==.*/\1/p' $dir/OrgIdP.tla); do
		if ! grep -qx "$p" $dir/witnesses.txt; then
			echo "$p: not in witnesses.txt"
			echo x >>"$work/fails"
			continue
		fi
		{ consts; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$p"; } >"$work/W-$p.cfg"
		tlc "$work/W-$p.cfg" >"$work/w.out" 2>&1 || true
		if grep -q "^Error: Invariant $p is violated" "$work/w.out"; then
			echo "$p: reached"
		else
			echo "$p: NOT reached"
			grep -m3 -E '^Error' "$work/w.out" || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}

case "${1:-ci}" in
coverage) coverage ;;
mutants) mutants ;;
witnesses) witnesses ;;
ci) coverage && mutants && witnesses ;;
*) echo "usage: $0 ci|coverage|mutants|witnesses" >&2; exit 2 ;;
esac
