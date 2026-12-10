#!/usr/bin/env bash
# Guard for the Windows and macOS workflow (.github/workflows/platforms.yml) and its skip list (scripts/ci/platform-skips.txt).
#   scripts/tests/ci-platforms.sh                         static checks of the workflow and the list
#   scripts/tests/ci-platforms.sh --check-skips OS FILE   every "SKIPPED <test>:" line in FILE (a test log) must be listed for OS
# A skip list line is: OS<TAB>TEST<TAB>REASON, with OS windows or macos, and a non-empty reason. Lines starting with # are comments.
set -u
cd "$(dirname "$0")/../.." || exit 2
W=.github/workflows/platforms.yml
L=scripts/ci/platform-skips.txt
fails=0
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

check_list() {
  [ -f "$L" ] || { bad "the skip list $L is missing"; return; }
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    case "$line" in ''|'#'*) continue ;; esac
    os=$(printf '%s' "$line" | cut -f1); t=$(printf '%s' "$line" | cut -f2); r=$(printf '%s' "$line" | cut -f3-)
    case "$os" in windows|macos) ;; *) bad "$L line $n: the platform must be windows or macos" ;; esac
    [ -n "$t" ] && [ "$t" != "$line" ] || bad "$L line $n: no test name (fields are tab-separated)"
    [ -n "$r" ] && [ "$r" != "$t" ] || bad "$L line $n: no reason"
  done < "$L"
}

if [ "${1:-}" = "--check-skips" ]; then
  os="${2:?--check-skips OS FILE}"; log="${3:?--check-skips OS FILE}"
  check_list
  [ -f "$log" ] || { bad "no test log $log"; echo "RESULT: $fails failed"; exit 1; }
  seen=0
  while IFS= read -r t; do
    seen=$((seen + 1))
    if ! grep -v '^#' "$L" | awk -F'\t' -v o="$os" -v t="$t" '$1 == o && $2 == t {f=1} END {exit !f}'; then
      bad "skip not in the list for $os: $t"
    fi
  done < <(sed -n 's/^SKIPPED \([^:]*\):.*/\1/p' "$log" | LC_ALL=C sort -u)
  echo "skips seen: $seen"
  echo "RESULT: $fails failed"
  [ "$fails" = 0 ]
  exit
fi

[ -f "$W" ] || { bad "the workflow $W is missing"; check_list; echo "RESULT: $fails failed"; exit 1; }
job() { # the body of one job: from "  NAME:" to the next two-space key
  awk -v j="  $1:" '$0 == j {on=1; next} on && /^  [A-Za-z0-9_-]+:/ {exit} on {print}' "$W"
}
for j in windows macos; do
  body=$(job "$j")
  [ -n "$body" ] || { bad "the workflow has no job \"$j\""; continue; }
  printf '%s\n' "$body" | grep -q "runs-on: ${j}-latest" || bad "job $j does not run on ${j}-latest"
  printf '%s\n' "$body" | grep -q 'ENTROPA_REQUIRE_TOOLS: "0"' || bad "job $j does not set ENTROPA_REQUIRE_TOOLS to \"0\""
  printf '%s\n' "$body" | grep -q -- '--nocapture' || bad "job $j does not print test output (--nocapture), so skips would be hidden"
  printf '%s\n' "$body" | grep -q "scripts/tests/ci-platforms.sh --check-skips $j " || bad "job $j does not check its skips against the list"
  printf '%s\n' "$body" | grep -q "hashFiles('Cargo.lock'" || bad "job $j has no cache keyed on Cargo.lock"
  for c in entropa-winsec entropa-core entropa-gate entropa-tokens entropa-tiers entropa-egress; do
    printf '%s\n' "$body" | grep -E 'cargo build ' | grep -qE -- "-p $c( |$)" || bad "job $j does not build $c (its cargo build line)"
    # on the test line the crate must come before the first "--" (after it, cargo passes words to the test binaries) and before any pipe
    printf '%s\n' "$body" | grep -E 'cargo test ' | sed -e 's/ -- .*//' -e 's/|.*//' | grep -qE -- "-p $c( |$)" || bad "job $j does not test $c (its cargo test line, before -- and any pipe)"
  done
done
# ENTROPA_REQUIRE_TOOLS stays "1" in the main workflow: the relaxation is for these two jobs only
grep -q 'ENTROPA_REQUIRE_TOOLS: "1"' .github/workflows/ci.yml || bad "ci.yml no longer requires the tools"
grep -n 'ENTROPA_REQUIRE_TOOLS' "$W" | grep -v '"0"' | grep -q . && bad "the platforms workflow sets ENTROPA_REQUIRE_TOOLS to something other than \"0\""
# every action is pinned by a full commit SHA, as in ci.yml
while IFS= read -r u; do
  printf '%s\n' "$u" | grep -qE '@[0-9a-f]{40}( |$)' || bad "action not pinned by a full commit SHA: $u"
done < <(grep -oE 'uses: [^ ]+( #.*)?' "$W")
check_list
echo "RESULT: $fails failed"
[ "$fails" = 0 ]
