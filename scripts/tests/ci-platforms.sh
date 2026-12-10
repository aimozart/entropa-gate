#!/usr/bin/env bash
# Guard for the Windows and macOS workflow (.github/workflows/platforms.yml) and its skip list (scripts/ci/platform-skips.txt).
#   scripts/tests/ci-platforms.sh                         static checks of the workflow and the list
#   scripts/tests/ci-platforms.sh --check-skips OS FILE   every "SKIPPED <test>:" line in FILE (a test log) must be listed for OS
# A skip list line is: OS<TAB>TEST<TAB>REASON, with OS windows or macos, and a non-empty reason. Lines starting with # are comments.
set -u
cd "$(dirname "$0")/../.." || exit 2
W=.github/workflows/platforms.yml
L="${L:-scripts/ci/platform-skips.txt}"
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

# the skip check itself: a skip listed for one platform only is refused for the other (a check that compared against the wrong
# platform would pass silently)
self_list="$(mktemp)"; self_log="$(mktemp)"
printf 'macos\tselftest_only_on_macos\ta reason for the self test\n' > "$self_list"
printf 'SKIPPED selftest_only_on_macos: x\n' > "$self_log"
L="$self_list" bash "$0" --check-skips windows "$self_log" >/dev/null 2>&1 && bad "the skip check accepts on windows a skip listed only for macos"
L="$self_list" bash "$0" --check-skips macos "$self_log" >/dev/null 2>&1 || bad "the skip check refuses on macos a skip listed for macos"
rm -f "$self_list" "$self_log"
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
  # the job is split into groups by a matrix (fail-fast off, so one group never cancels another); each group names its crates in
  # matrix "packages", the build and test lines use exactly those, and every slice crate is in exactly one group
  printf '%s\n' "$body" | grep -qE '^\s+fail-fast: false' || bad "job $j is not a matrix with fail-fast: false"
  printf '%s\n' "$body" | grep -E 'cargo build ' | grep -qF '${{ matrix.packages }}' || bad "job $j: its cargo build line does not build \${{ matrix.packages }}"
  printf '%s\n' "$body" | grep -E 'cargo test ' | sed -e 's/ -- .*//' -e 's/|.*//' | grep -qF '${{ matrix.packages }}' || bad "job $j: its cargo test line does not test \${{ matrix.packages }} (before -- and any pipe)"
  pk="$(printf '%s\n' "$body" | sed -nE 's/^\s+packages: *"?([^"]*)"?\s*$/\1/p')"
  for c in entropa-winsec entropa-core entropa-gate entropa-tokens entropa-tiers entropa-egress entropa-ledger entropa-nodecore entropa-platinum entropa-standards entropa-try entropa-try-http entropa-api entropa-approvals entropa-bundle-verify entropa-contact entropa-council entropa-explorer entropa-kms entropa-mcp entropa-policy entropa-synthetic entropa-witness entropa-witnessd entropa-check entropa-mockview entropa-release entropa-detector-runtime; do
    n="$(printf '%s\n' "$pk" | grep -oE -- "-p $c( |$)" | wc -l)"
    [ "$n" = 1 ] || bad "job $j: $c is in $n matrix groups (must be exactly 1)"
  done
  # every crate of the workspace is in the list above, so a new crate cannot be left out of every group unnoticed
  listed="$(sed -nE 's/^\s+for c in (entropa-winsec [^;]*); do$/\1/p' "$0" | head -1)"
  for f in crates/*/Cargo.toml; do
    c="$(sed -nE 's/^name = "([^"]+)"$/\1/p' "$f" | head -1)"
    printf ' %s ' "$listed" | grep -qF " $c " || bad "job $j: the workspace crate $c is not in the slice list, so no group runs it"
  done
  # a time limit, with its reason on the line above
  printf '%s\n' "$body" | grep -B1 -E '^\s+timeout-minutes: [0-9]+' | head -1 | grep -qE '^\s*#.*reason' || bad "job $j: timeout-minutes has no '# reason: ...' line above it"
done
# the admin UI that entropa-api compiles in: built with npm, which needs the network, so ONLY the api group does it, before its
# cargo build, only from the lock file (npm ci, never npm install), without install scripts, audit or fund calls, printing Node's version
ui="$(python3 - "$W" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
bad = []
for j in ("windows", "macos"):
    job = d["jobs"][j]
    groups = job["strategy"]["matrix"]["include"]
    api = [g for g in groups if "entropa-api" in g["packages"].split()]
    if len(api) != 1 or api[0]["packages"].split() != ["-p", "entropa-api"]:
        bad.append(f"job {j}: entropa-api is not alone in one matrix group"); continue
    name = api[0]["name"]
    steps = job["steps"]
    runs = [(i, s) for i, s in enumerate(steps) if "npm" in str(s.get("run", ""))]
    if not runs:
        bad.append(f"job {j}: no step builds the admin UI"); continue
    for i, s in runs:
        r = str(s["run"])
        if str(s.get("if", "")).replace(" ", "") != f"matrix.name=='{name}'":
            bad.append(f"job {j}: an npm step does not run only for the {name} group (if: matrix.name == '{name}')")
        if s.get("working-directory") != "admin-ui":
            bad.append(f"job {j}: the npm step does not run in admin-ui")
        for l in r.splitlines():
            w = l.split()
            if w[:1] == ["npm"] and w[1:2] not in (["ci"], ["run"]):
                bad.append(f"job {j}: npm used for something other than ci or run: {l.strip()}")
            if w[:2] == ["npm", "ci"] and not {"--ignore-scripts", "--no-audit", "--no-fund"} <= set(w):
                bad.append(f"job {j}: npm ci without --ignore-scripts --no-audit --no-fund: {l.strip()}")
        if "npm ci" not in r or "npm run build" not in r or "node --version" not in r:
            bad.append(f"job {j}: the UI step must print node --version, run npm ci and npm run build")
        build = [k for k, t in enumerate(steps) if "cargo build" in str(t.get("run", ""))]
        if not build or i > build[0]:
            bad.append(f"job {j}: the UI step is not before cargo build")
for b in bad: print(b)
PY
)"
[ -z "$ui" ] || while IFS= read -r l; do bad "$l"; done <<< "$ui"
# release's SBOM tests read `cargo metadata --offline` for the whole workspace on Linux's target list, so the group that tests
# entropa-release first downloads every locked package (cargo fetch --locked, which a group's own build does not do): ONLY that
# group, before its test step, with the reason in a comment line directly above the step
fetch="$(python3 - "$W" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
raw = open(sys.argv[1]).read().split("\n")
bad = []
for j in ("windows", "macos"):
    job = d["jobs"][j]
    rel = [g for g in job["strategy"]["matrix"]["include"] if "entropa-release" in g["packages"].split()]
    if len(rel) != 1:
        bad.append(f"job {j}: entropa-release is not in exactly one group"); continue
    name = rel[0]["name"]
    steps = job["steps"]
    f = [(i, s) for i, s in enumerate(steps) if "cargo fetch" in str(s.get("run", ""))]
    if len(f) != 1:
        bad.append(f"job {j}: no single cargo fetch step for the {name} group (release's SBOM tests need every locked package)"); continue
    i, s = f[0]
    if str(s.get("if", "")).replace(" ", "") != f"matrix.name=='{name}'":
        bad.append(f"job {j}: the cargo fetch step does not run only for the {name} group (if: matrix.name == '{name}')")
    if "cargo fetch --locked" not in str(s["run"]):
        bad.append(f"job {j}: the fetch step is not cargo fetch --locked")
    test = [k for k, t in enumerate(steps) if "cargo test" in str(t.get("run", ""))]
    if not test or i > test[0]:
        bad.append(f"job {j}: the cargo fetch step is not before the test step")
    n = [k for k, l in enumerate(raw) if "name:" in l and str(s.get("name")) in l]
    if not n or not any(raw[k - 1].strip().startswith("#") and "reason" in raw[k - 1] for k in n):
        bad.append(f"job {j}: the cargo fetch step has no '# reason: ...' line directly above it")
for b in bad: print(b)
PY
)"
[ -z "$fetch" ] || while IFS= read -r l; do bad "$l"; done <<< "$fetch"
# standards' m10 drives the real release node binary (target/release/entropa-platinum) and skips without it: the group that tests
# entropa-standards builds it (cargo build --release --locked -p entropa-platinum) before its test step, ONLY that group, with
# the reason in a comment line directly above the step, so m10 runs there instead of skipping
relb="$(python3 - "$W" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
raw = open(sys.argv[1]).read().split("\n")
bad = []
for j in ("windows", "macos"):
    job = d["jobs"][j]
    g = [g for g in job["strategy"]["matrix"]["include"] if "entropa-standards" in g["packages"].split()]
    if len(g) != 1:
        bad.append(f"job {j}: entropa-standards is not in exactly one group"); continue
    name = g[0]["name"]
    steps = job["steps"]
    f = [(i, s) for i, s in enumerate(steps) if "cargo build --release" in str(s.get("run", ""))]
    if len(f) != 1:
        bad.append(f"job {j}: no single release build step for the {name} group (standards' m10 needs the release entropa-platinum)"); continue
    i, s = f[0]
    if str(s.get("if", "")).replace(" ", "") != f"matrix.name=='{name}'":
        bad.append(f"job {j}: the release build step does not run only for the {name} group (if: matrix.name == '{name}')")
    if str(s["run"]).split() != ["cargo", "build", "--release", "--locked", "-p", "entropa-platinum"]:
        bad.append(f"job {j}: the release build step is not exactly cargo build --release --locked -p entropa-platinum")
    test = [k for k, t in enumerate(steps) if "cargo test" in str(t.get("run", ""))]
    if not test or i > test[0]:
        bad.append(f"job {j}: the release build step is not before the test step")
    n = [k for k, l in enumerate(raw) if "name:" in l and str(s.get("name")) in l]
    if not n or not any(raw[k - 1].strip().startswith("#") and "reason" in raw[k - 1] for k in n):
        bad.append(f"job {j}: the release build step has no '# reason: ...' line directly above it")
for b in bad: print(b)
PY
)"
[ -z "$relb" ] || while IFS= read -r l; do bad "$l"; done <<< "$relb"
grep -qE '^\s*#.*[Nn]ode.*(18|minimum)' "$W" || bad "the platforms workflow does not state the minimum Node version in a comment"
# the heavy suites run at the same reduced sizes as the main workflow's pull-request run (its top-level caps), never larger
top_env() { awk '/^env:[[:space:]]*$/ {on=1; next} on && /^[^[:space:]]/ {exit} on {print}' "$1"; }
while IFS= read -r line; do
  v="$(printf '%s' "$line" | sed -nE 's/^\s+([A-Z0-9_]+): *"?([0-9]+)"?\s*$/\1/p')"; [ -n "$v" ] || continue
  [ "$v" = ENTROPA_REQUIRE_TOOLS ] && continue # these jobs set it to "0" on purpose (checked above)
  val="$(printf '%s' "$line" | sed -nE 's/^\s+[A-Z0-9_]+: *"?([0-9]+)"?\s*$/\1/p')"
  top_env "$W" | grep -qE "^\s+$v: *\"?$val\"?\s*$" || bad "the platforms workflow does not cap $v at $val as ci.yml does"
done < <(top_env .github/workflows/ci.yml)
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
