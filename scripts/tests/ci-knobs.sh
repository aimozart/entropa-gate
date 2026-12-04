#!/usr/bin/env bash
# CI-SPEED lever B: the heavy suites read their size from an environment variable through a helper `size(VAR, FULL)`, where FULL is
# today's count. Unset, the suite runs at full size (local runs and the nightly job); set (the PR job), it runs smaller and prints
# "reduced counts: ... not a result", because the bars stated in the results are claimed only from full-size runs.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
check() { # file var full
  local f="$1" v="$2" n="$3"
  grep -qE "size\(\"$v\", *$n\)" "$f" && ok "$f reads $v with full size $n" || bad "$f does not read $v through size(\"$v\", $n)"
  grep -q 'reduced counts:' "$f" && grep -q 'not a result' "$f" && ok "$f says when its counts are reduced" || bad "$f has no 'reduced counts: ... not a result' message"
}
check crates/tiers/tests/battery.rs AT_BATTERY_PER_CLASS 300
check crates/tiers/tests/at2b_battery.rs AT_BATTERY_PER_CLASS 300
check crates/tiers/tests/at3_battery.rs AT_BATTERY_PER_CLASS 300
check crates/tiers/tests/incremental_big.rs INCREMENTAL_BIG_APPENDS 3_000
check crates/egress/tests/hardening_panic.rs HARDENING_CASES 400_000
check crates/try/tests/contract.rs TRY_CONTRACT_CALLS 20_000
exit $fail
