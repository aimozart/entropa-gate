#!/usr/bin/env bash
# A push to a pull request replaces the run of the push before it: that run is cancelled, so it does not hold a runner for a commit
# nobody will merge. On main a run that has started always finishes; only one that still waits is replaced by a newer one. A run
# started by the schedule or by hand is in a group of its own, so nothing replaces it. The release, publish and weekly package
# workflows have no group at all, and neither has modules.yml: each of its runs tests only what changed since the push before it, so
# a run that was replaced would leave its modules untested. A cancelled check is not a pass.
# The price: the summary job "check" of ci.yml runs always(), also in a cancelled run, so the replaced run is over only when that job
# has had a machine, and the new run waits for it (20 minutes were seen). It stays that way: without always() the job would be skipped
# in such a run, and GitHub can count a skipped check as passed.
# GitHub itself requires no check here: the maintainers hold a merge back until every check has passed (docs/public/KNOWN-LIMITS.md).
# Usage: scripts/tests/ci-concurrency.sh [WORKFLOW_DIR]
set -uo pipefail
cd "$(dirname "$0")/../.."
D="${1:-.github/workflows}"
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
want='concurrency:
  group: ${{ github.workflow }}-${{ (github.event_name == '\''pull_request'\'' || github.event_name == '\''push'\'') && github.ref || github.run_id }}
  cancel-in-progress: ${{ github.event_name == '\''pull_request'\'' }}'
for f in "$D"/*.yml "$D"/*.yaml; do
  [ -f "$f" ] || continue
  n=$(grep -cE '^[[:space:]]*"?(concurrency|cancel-in-progress)"?[[:space:]]*:' "$f")
  case "$(basename "$f")" in
    release.yml|publish.yml|package-static.yml|modules.yml)
      if [ "$n" = 0 ]; then ok "$f: no run is ever replaced"; else bad "$f: a run here must never be replaced or cancelled"; fi ;;
    *)
      got="$(awk '/^concurrency:/ {on=1; print; next} on && /^[^ ]/ {exit} on {print}' "$f")"
      if [ "$got" = "$want" ] && [ "$n" = 2 ]; then ok "$f: only a pull request's replaced run is cancelled"
      else bad "$f: not the one concurrency rule every other workflow has"; fi ;;
  esac
done
exit $fail
