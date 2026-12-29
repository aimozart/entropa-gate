#!/usr/bin/env bash
# The static package tests (pkg1-install, pkg1-bite) run in their own workflow. It starts on a schedule or by hand, never on
# a pull request or a push, it is not part of the pull request gate, and a surviving mutation fails it.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
wf=.github/workflows/package-static.yml
[ -f "$wf" ] || { bad "$wf is missing"; exit 1; }
# the lines that are not comments
body=$(sed 's/^[[:space:]]*#.*//' "$wf")
has() { printf '%s\n' "$body" | grep -qE -- "$1"; }
triggers=$(printf '%s\n' "$body" | awk '/^on:/{on=1;next} on && /^[^ ]/{exit} on && /^  [a-z_]+:/{sub(/:.*/,"");sub(/^  /,"");print}' | LC_ALL=C sort | tr '\n' ' ')
[ "$triggers" = "schedule workflow_dispatch " ] && ok "it starts on a schedule or by hand only" || bad "its triggers are: $triggers"
for t in pkg1-install pkg1-bite; do
  has "scripts/tests/$t\.sh" && ok "it runs $t" || bad "it does not run $t"
done
has "grep .*survived" && ok "a surviving mutation is looked for" || bad "a surviving mutation would pass"
has "continue-on-error" && bad "a step is allowed to fail" || ok "no step is allowed to fail"
exit $fail
