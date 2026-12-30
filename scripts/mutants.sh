#!/usr/bin/env bash
# Mutation testing. Usage: scripts/mutants.sh [crate ...]  (default: entropa-core entropa-kms)
set -euo pipefail
source "$(dirname "$0")/lib-docker.sh"
source "$(dirname "$0")/lib-mutants-endless.sh"
endless="$(cd "$(dirname "$0")" && pwd)/mutants-endless.txt"
pkgs=("$@"); [ ${#pkgs[@]} -gt 0 ] || pkgs=(entropa-core entropa-kms)
# CARGO_TARGET_DIR must be unset: parallel jobs sharing one target dir clobber each other's mutated builds (flaky MISSED results seen on 2026-10-20).
# Jobs: ENTROPA_MUTANTS_JOBS, else JOBS, else 4 (peak RAM was about 10 GiB with 2 jobs; check it stays under the container cap, raise
# ENTROPA_DEV_MEMORY if not). Timeout: ENTROPA_MUTANTS_TIMEOUT, else MUTANTS_TIMEOUT, else 30 s. The container limits come from lib-docker.sh.
# Light test mode: ENTROPA_FAST_TESTS=1 (default here, mutation runs ONLY; check.sh and CI never set it) is read by the test helpers of the crates
# that support it (today: entropa-ledger) to use fewer scenarios and proptest cases with the same assertions. A survivor found in the light mode must
# be re-checked with ENTROPA_FAST_TESTS=0 before it counts as a gap (the light mode can only add survivors, never hide one).
jobs="${ENTROPA_MUTANTS_JOBS:-${JOBS:-4}}"
timeout_s="${ENTROPA_MUTANTS_TIMEOUT:-${MUTANTS_TIMEOUT:-30}}"
export ENTROPA_FAST_TESTS="${ENTROPA_FAST_TESTS:-1}"
echo "mutants: jobs=$jobs timeout=${timeout_s}s fast_tests=$ENTROPA_FAST_TESTS $(dev_limits)" >&2
# Each crate is a run of its own with its report in /work/target/mutants/<crate>, so missed changes in one do not keep the next from
# running; the script ends with a failure if any run failed. On a fresh checkout the build directory mounted there does not exist yet, and
# cargo mutants does not create the report's parent, so it is made here first.
mkdir -p "${ENTROPA_TARGET_CACHE:-$ROOT/target}/mutants"
result=0
for p in "${pkgs[@]}"; do
  # entropa-kms: its two clients are behind features; without them they are not compiled, and every change in them counts as missed
  args=(--package "$p"); [ "$p" != entropa-kms ] || args+=(--all-features)
  echo "== mutants: $p" >&2
  code=0
  IN_DEV_PASS_ENV="ENTROPA_FAST_TESTS" in_dev env -u CARGO_TARGET_DIR cargo mutants "${args[@]}" --jobs "$jobs" --timeout "$timeout_s" --output "/work/target/mutants/$p" || code=$?
  [ -z "${ENTROPA_DEV_DRY_RUN:-}" ] || continue # nothing was run, so there is no report
  # a change that ran too long is noticed only where scripts/mutants-endless.txt names it, and each one named there must have run too long
  report="${ENTROPA_TARGET_CACHE:-$ROOT/target}/mutants/$p/mutants.out"
  if [ "$code" != 0 ] && [ "$code" != 3 ]; then
    echo "mutants: $p ended with $code (2: changes no test caught, 3: a run took too long)" >&2; result=1
  elif [ ! -f "$report/timeout.txt" ] || [ ! -f "$report/missed.txt" ]; then
    echo "mutants: $p ended with $code and left no report" >&2; result=1
  else
    [ ! -s "$report/missed.txt" ] || { echo "mutants: $p missed changes" >&2; result=1; }
    endless_only "$endless" "crates/${p#entropa-}/" < "$report/timeout.txt" >&2 || result=1
  fi
done
exit "$result"
