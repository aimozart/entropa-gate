#!/usr/bin/env bash
# A skipped check is not a proof, so a skip must be seen. Every note a test prints when it gives up early (a tool or program that is
# missing, an action that is not permitted, a build that is not there) starts with the exact marker the platform skip check reads:
#   SKIPPED <test>: <reason>
# A note without the marker passes silently and never reaches the skip list. Also: the m10 node-binary test of entropa-standards needs
# a release entropa-platinum, so every CI script that runs the workspace's tests builds it first and m10 treats a missing binary like a missing tool
# (a failure when ENTROPA_REQUIRE_TOOLS=1).
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
hits="$(git ls-files 'crates/*/tests/*.rs' 'crates/*/tests/**/*.rs' | xargs grep -nE '(e?println!|e?print!)\(' \
  | grep -iE 'skip|not permitted|not built|not installed|not available|cannot run' | grep -vE '"SKIPPED [a-z0-9_{}]+: ')"
[ -z "$hits" ] && ok "every early-exit note in test code starts with 'SKIPPED <test>: '" || {
  while IFS= read -r h; do bad "a skip note without the SKIPPED marker: ${h:0:160}"; done <<< "$hits"; }
# the marker form the platform skip check reads is still the one this guard asks for
grep -q 'SKIPPED' scripts/tests/ci-platforms.sh || bad "ci-platforms.sh no longer reads SKIPPED lines"
# m10: the release node binary is built before the tests, and a missing one fails when tools are required
# every script a ci.yml job runs that runs the whole workspace's tests (cargo test or cargo llvm-cov, --workspace) builds it first,
# because those jobs set ENTROPA_REQUIRE_TOOLS=1 and m10 would fail there without it
for f in $(grep -E '^\s+(- )?run: ' .github/workflows/ci.yml | grep -oE 'scripts/[a-z0-9_.-]+\.sh' | sort -u); do
  grep -qE 'cargo (test|llvm-cov) --workspace' "$f" || continue
  awk '/cargo build --release --locked -p entropa-platinum/ && !b {b=NR} /cargo (test|llvm-cov) --workspace/ && !t {t=NR} END {exit !(b && t && b < t)}' "$f" \
    && ok "$f builds the release entropa-platinum before it runs the workspace's tests" \
    || bad "$f runs the workspace's tests without first building the release entropa-platinum (m10 fails when tools are required)"
done
# h13_props measures heap growth only when its binary runs single-threaded (the reading is process-wide); a multi-threaded run
# leaves the heap budget unasserted, so the main check runs it once more, single-threaded
grep -qE 'cargo test .*-p entropa-standards --test h13_props .*-- .*--test-threads=1' scripts/check.sh \
  && ok "scripts/check.sh runs h13_props single-threaded, so its heap budget is asserted" \
  || bad "scripts/check.sh never runs h13_props single-threaded: its heap budget is asserted in no CI run"
m10="$(awk '/^fn m10_/ {on=1} on {print} on && /^}/ {exit}' crates/standards/tests/mcp_protocol.rs)"
printf '%s\n' "$m10" | grep -q 'ENTROPA_REQUIRE_TOOLS' && ok "m10 fails on a missing node binary when tools are required" \
  || bad "m10 does not fail on a missing node binary when ENTROPA_REQUIRE_TOOLS=1"
exit $fail
