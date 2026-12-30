#!/usr/bin/env bash
# Line coverage with cargo-llvm-cov. FLOOR (percent, default 0 = report only) fails the run when below.
set -euo pipefail
source "$(dirname "$0")/lib-docker.sh"
[ -d "$ROOT/admin-ui/dist" ] || "$ROOT/scripts/build-admin-ui.sh"
# A child that a test runs under a file size limit writes no profile (the limit would cut it, and one broken profile ends the run),
# so what only such a child runs counts as not covered. scripts/tests/ci-nightly.sh holds the tests to it.
left="$(grep -rnE 'ulimit -f' "$ROOT/crates" --include='*.rs' | grep -vE '^[^:]+:[0-9]+: *//' || true)"
echo "coverage: $(grep -c . <<< "$left" || true) places in $(cut -d: -f1 <<< "$left" | sort -u | grep -c . || true) test files run a child without a profile; what only it runs counts as not covered"
in_dev cargo llvm-cov --workspace --locked --summary-only --fail-under-lines "${FLOOR:-0}"
