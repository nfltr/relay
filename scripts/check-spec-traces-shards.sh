#!/bin/sh
# check-spec-traces-shards.sh (make check-meta): spec-traces-1 and
# spec-traces-2 together run spec-traces' steps, each once: the 15 steps
# spec-traces ran before the split (lane ROUNDFAST). A step added to a shard
# is added here too.
set -eu
cd "$(dirname "$0")/.."
want='./scripts/spec.sh traces
./scripts/spec-appenrol.sh traces
./scripts/spec-enrol.sh replicas
./scripts/spec-enrol.sh fresh
./scripts/spec-enrol.sh live
./scripts/spec-enrol.sh traces
./scripts/spec-orgmove.sh live
./scripts/spec-orgmove.sh traces
./scripts/spec-people.sh traces
PROVERIF_FULL=1 ./spec/proverif/run.sh
./scripts/spec-grant.sh traces
./scripts/spec-crossgrant.sh traces
./scripts/spec-onegroup.sh traces
./scripts/spec-rootheld.sh full
./scripts/spec-rootheld.sh traces'
w=$(printf '%s\n' "$want" | sort)
for t in "spec-traces-1 spec-traces-2" spec-traces; do
	# shellcheck disable=SC2086 # the targets are words
	g=$(${MAKE:-make} -s -n $t | sort)
	[ "$g" = "$w" ] || {
		echo "check-spec-traces-shards: make $t runs other steps than spec-traces' 15, each once:" >&2
		printf '%s\n' "$w" >"${TMPDIR:-/tmp}/sts.want.$$" && printf '%s\n' "$g" | diff "${TMPDIR:-/tmp}/sts.want.$$" - >&2 || true
		rm -f "${TMPDIR:-/tmp}/sts.want.$$"
		exit 1
	}
done
echo "check-spec-traces-shards: spec-traces-1 and spec-traces-2 run spec-traces' 15 steps, each once"
