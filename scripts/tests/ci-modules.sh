#!/usr/bin/env bash
# The per-module pipelines (.github/workflows/modules.yml, scripts/ci/): their list names real things, and a red run says why.
#  1. every package in scripts/ci/modules.json is a package of the workspace, every path is there, and each package's own folder is
#     under one of its module's paths (else a change to it would start nothing);
#  2. scripts/ci/module.sh shows the last 60 lines of a step that failed (fmt, clippy, test), and nothing of one that passed;
#  3. it builds admin-ui/dist, as scripts/check.sh does, when a package of the module needs entropa-api (also through a test
#     dependency) and it is not there, and only then; a build that fails stops the module.
#  4. module.sh fetches every locked crate before it tests: a test may ask cargo about the whole workspace offline, and a new machine
#     has only the crates of its own module;
#  5. a run that starts and tests nothing must not look green: a change to these scripts or to the workflow runs every module, and so
#     does a base that is not known; a file moved out of a module counts for the module that lost it; a long list of files is read
#     whole; a list of modules that cannot be read is an error, in changed.sh, in the workflow's own step and in run-changed.sh;
#  6. every crate is in exactly one module, and a missing tool fails a test there instead of skipping it.
#  7. scripts/deploy-evidence.sh says on stderr when a receipt was not recorded, and the deploy goes on.
# Part 1 is also run on lists with one thing wrong. Parts 2 to 4 run module.sh in a scratch folder with a stand-in for cargo, part 5
# runs changed.sh in a scratch repository.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$HERE"
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
tmp="$(mktemp -d "${TMPDIR:-/tmp}/cimodules.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

check_list() { # check_list FILE: prints what is wrong with it
  python3 - "$1" <<'PY'
import json, os, re, sys
members = re.search(r"^members = \[(.*?)\]", open("Cargo.toml").read(), re.S | re.M).group(1)
folder = {}
for d in re.findall(r'"([^"]+)"', members):
    folder[re.search(r'^name = "([^"]+)"', open(d + "/Cargo.toml").read(), re.M).group(1)] = d + "/"
modules = json.load(open(sys.argv[1]))
if not modules: print("no module at all")
for m, v in modules.items():
    if not v["packages"] or not v["paths"]: print(f"{m}: no package or no path")
    for p in v["paths"]:
        if not os.path.exists(p): print(f"{m}: the path {p!r} is not there")
    for p in v["packages"]:
        if p not in folder: print(f"{m}: the package {p!r} is not in the workspace")
        elif not any(folder[p].startswith(x) for x in v["paths"]): print(f"{m}: a change in {folder[p]} does not start it")
PY
}
out="$(check_list scripts/ci/modules.json 2>&1)"
[ -z "$out" ] && ok "1 every module names packages and paths that are there" || bad "1 modules.json: $out"
while IFS='|' read -r what json; do
  printf '%s' "$json" > "$tmp/list.json"
  [ -n "$(check_list "$tmp/list.json" 2>&1)" ] && ok "1 refused: $what" || bad "1 not refused: $what"
done <<'LISTS'
an unknown package|{"a": {"packages": ["entropa-core", "entropa-gone"], "paths": ["crates/core/"]}}
a path that is not there|{"a": {"packages": ["entropa-core"], "paths": ["crates/core/", "crates/gone/"]}}
a package whose folder is in no path|{"a": {"packages": ["entropa-core", "entropa-kms"], "paths": ["crates/core/"]}}
a module without packages|{"a": {"packages": [], "paths": ["crates/core/"]}}
no module|{}
LISTS

one_each() { # one_each FILE: prints every crate that is not under the path of exactly one module
  python3 - "$1" <<'PY'
import json, re, sys
members = re.search(r"^members = \[(.*?)\]", open("Cargo.toml").read(), re.S | re.M).group(1)
modules = json.load(open(sys.argv[1]))
for d in re.findall(r'"([^"]+)"', members):
    name = re.search(r'^name = "([^"]+)"', open(d + "/Cargo.toml").read(), re.M).group(1)
    by_path = [m for m, v in modules.items() if any((d + "/").startswith(p) for p in v["paths"])]
    by_name = [m for m, v in modules.items() if name in v["packages"]]
    if len(by_path) != 1 or by_path != by_name: print(f"{d}: started by {by_path}, tested by {by_name}")
PY
}
out="$(one_each scripts/ci/modules.json 2>&1)"
[ -z "$out" ] && ok "6 every crate is started and tested by exactly one module" || bad "6 $out"
for change in 'del(.ledger)' '.core.paths += ["crates/kms/"]' '.core.packages += ["entropa-kms"]' '.ledger.packages = []'; do
  jq "$change" scripts/ci/modules.json > "$tmp/list.json"
  [ "$(one_each "$tmp/list.json" 2>&1 | wc -l)" -gt "$(one_each scripts/ci/modules.json 2>&1 | wc -l)" ] && ok "6 seen: $change" || bad "6 not seen: $change"
done
grep -qE '^  ENTROPA_REQUIRE_TOOLS: "1"$' .github/workflows/modules.yml && ok "6 the workflow requires the tools" || bad "6 modules.yml does not set ENTROPA_REQUIRE_TOOLS to 1"

mkdir -p "$tmp/bin" "$tmp/repo/scripts/ci" "$tmp/home"
cp scripts/ci/module.sh "$tmp/repo/scripts/ci/"
echo '{"one": {"packages": ["entropa-a", "entropa-b"], "paths": ["crates/a/"], "release": null}}' > "$tmp/repo/scripts/ci/modules.json"
cat > "$tmp/bin/cargo" <<'STUB'
#!/usr/bin/env bash
echo "cargo $*" >> "$STUB_LOG"
if [ "$1" = tree ]; then
  [ "${STUB_FAIL:-}" = tree ] && { echo "no such package"; exit 101; }
  printf 'entropa-a v0.2.0 (/x)\nserde v1.0.0\n'; [ -z "${STUB_API:-}" ] || echo 'entropa-api v0.2.0 (/x)'; exit 0
fi
for i in $(seq 100); do echo "$1 says line $i."; done
[ "$1" = test ] && echo "test result: ok. 3 passed; 0 failed; 0 ignored"
[ "$1" != "${STUB_FAIL:-}" ]
STUB
cat > "$tmp/repo/scripts/build-admin-ui.sh" <<'STUB'
#!/usr/bin/env bash
echo "build-admin-ui" >> "$STUB_LOG"
[ -z "${STUB_ADMIN_FAILS:-}" ] || { echo "npm says no"; exit 1; }
mkdir -p admin-ui/dist
STUB
chmod +x "$tmp/bin/cargo" "$tmp/repo/scripts/build-admin-ui.sh"
run() { # run <env assignments>: sets out, rc and log
  : > "$tmp/log"
  out="$(cd "$tmp/repo" && env HOME="$tmp/home" EVIDENCE_DIR="$tmp/home" PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/log" "$@" scripts/ci/module.sh one 2>&1)"; rc=$?
  log="$(cat "$tmp/log")"
}
run A=1
{ [ "$rc" -eq 0 ] && [[ "$out" == *"3 passed, 0 failed; result: PASS"* ]]; } && ok "2 a module with nothing wrong passes" || bad "2 exit $rc: ${out:0:300}"
[[ "$out" != *"says line"* ]] && ok "2 and shows no step's output" || bad "2 it shows the output of a step that passed"
for step in "fmt -p entropa-a -p entropa-b -- --check" "clippy -p entropa-a -p entropa-b --all-targets --locked -- -D warnings" "test -p entropa-a -p entropa-b --locked"; do
  grep -qxF "cargo $step" <<< "$log" && ok "2 it runs cargo $step" || bad "2 it does not run cargo $step"
done
for step in fmt clippy test; do
  run STUB_FAIL=$step
  [ "$rc" -ne 0 ] && ok "2 $step fails: the module fails" || bad "2 $step fails and the module passes"
  # the stand-in for test writes one line more, its result
  first=$([ $step = test ] && echo 42 || echo 41)
  { [[ "$out" == *"$step says line 100."* ]] && [[ "$out" == *"$step says line $first."* ]]; } && ok "2 $step fails: its last lines are shown" || bad "2 $step fails and its last lines are not shown"
  [[ "$out" != *"$step says line $((first - 1))."* ]] && ok "2 $step fails: not more than 60 lines" || bad "2 $step fails: more than 60 lines are shown"
done
run A=1
[[ "$log" != *build-admin-ui* ]] && ok "3 a module that does not need the admin page does not build it" || bad "3 it builds the admin page for nothing"
run STUB_API=1
{ [ "$rc" -eq 0 ] && [[ "$(grep -v '^cargo tree\|^cargo fmt' <<< "$log" | head -1)" = build-admin-ui ]]; } && ok "3 one that needs it builds it before clippy and test" || bad "3 the admin page is not built first: $log"
run STUB_API=1
[[ "$log" != *build-admin-ui* ]] && ok "3 with admin-ui/dist there it is not built again" || bad "3 it is built again"
mv "$tmp/repo/admin-ui" "$tmp/admin-ui-before" 2>/dev/null
run STUB_API=1 STUB_ADMIN_FAILS=1
{ [ "$rc" -ne 0 ] && [[ "$out" == *"npm says no"* ]]; } && ok "3 a build of the admin page that fails is shown and fails the module" || bad "3 a failed build of the admin page: exit $rc, ${out:0:200}"
run STUB_FAIL=tree
{ [ "$rc" -ne 0 ] && [[ "$out" == *"no such package"* ]]; } && ok "3 a package cargo does not know is said and fails the module" || bad "3 cargo tree fails: exit $rc, ${out:0:200}"
run A=1
{ grep -qxF "cargo fetch --locked" <<< "$log" && [[ "$(grep '^cargo fetch\|^cargo test' <<< "$log" | head -1)" = "cargo fetch --locked" ]]; } && ok "4 every locked crate is fetched before the tests" || bad "4 the locked crates are not fetched before the tests: $log"
run STUB_FAIL=fetch
{ [ "$rc" -ne 0 ] && [[ "$log" != *"cargo test"* ]]; } && ok "4 a fetch that fails fails the module" || bad "4 a failed fetch: exit $rc"

c="$tmp/changes"; mkdir -p "$c/scripts/ci" "$c/.github/workflows" "$c/crates/a" "$c/crates/b" "$c/docs"
cp scripts/ci/changed.sh "$c/scripts/ci/"
echo '{"one": {"packages": ["entropa-a"], "paths": ["crates/a/"]}, "two": {"packages": ["entropa-b"], "paths": ["crates/b/"]}}' > "$c/scripts/ci/modules.json"
g() { git -C "$c" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
g init -q . && g add -A && g commit -q -m base
while IFS='|' read -r file want; do
  echo "# changed" >> "$c/$file"; g add -A; g commit -q -m "$file"
  got="$(cd "$c" && bash scripts/ci/changed.sh HEAD~1 2>&1 | paste -sd, -)"
  [ "$got" = "$want" ] && ok "5 a change to $file runs: ${want:-nothing}" || bad "5 a change to $file runs '$got', wanted '$want'"
done <<'CHANGES'
crates/a/lib.rs|one
docs/page.md|
Cargo.lock|one,two
scripts/ci/module.sh|one,two
scripts/ci/changed.sh|one,two
.github/workflows/modules.yml|one,two
CHANGES
# what changed.sh itself says, and its exit code, for a base
from() { got="$(cd "$c" && bash scripts/ci/changed.sh "$1" 2>/dev/null | paste -sd, -; exit "${PIPESTATUS[0]}")"; rc=$?; }
for base in 0000000000000000000000000000000000000000 1234567890123456789012345678901234567890 all; do
  from "$base"; { [ "$rc" -eq 0 ] && [ "$got" = "one,two" ]; } && ok "5 a base that is not known (${base:0:8}) runs every module" || bad "5 base ${base:0:8}: exit $rc, '$got'"
done
g mv crates/a/lib.rs docs/lib.rs; g commit -q -m moved; from HEAD~1
[ "$got" = one ] && ok "5 a file moved out of a module runs the module that lost it" || bad "5 a file moved out of a module runs '$got'"
long=$(printf 'x%.0s' $(seq 180)); mkdir -p "$c/docs/many"; for i in $(seq 1500); do : > "$c/docs/many/$long$i"; done
echo "# changed" >> "$c/Cargo.lock"; g add -A; g commit -q -m many; from HEAD~1
[ "$got" = "one,two" ] && ok "5 a long list of files is read whole" || bad "5 with a long list of files it runs '$got'"
# the workflow's own step, with the base put in as GitHub does
python3 - > "$tmp/plan.sh" <<'PY'
import re
t = open(".github/workflows/modules.yml").read()
step = t[t.index("id: p"):t.index("  module:")]
m = re.search(r"run: \|\n((?: {10}.*\n|\n)+)", step)
code = re.sub(r"^ {10}", "", m.group(1), flags=re.M) if m else re.search(r"run: (.*)", step).group(1)
print(re.sub(r"\$\{\{.*?\}\}", "HEAD~1", code))
PY
plan() { : > "$tmp/output"; (cd "$c" && GITHUB_OUTPUT="$tmp/output" bash -e "$tmp/plan.sh") >/dev/null 2>&1; rc=$?; got="$(cat "$tmp/output")"; }
plan; { [ "$rc" -eq 0 ] && [ "$got" = 'modules=["one","two"]' ]; } && ok "5 the workflow's step names the modules" || bad "5 the workflow's step: exit $rc, $got"
echo "more" >> "$c/docs/page.md"; g add -A; g commit -q -m docs
plan; { [ "$rc" -eq 0 ] && [ "$got" = 'modules=[]' ]; } && ok "5 and none for a change to a page" || bad "5 the workflow's step for a page: exit $rc, $got"
cp scripts/ci/run-changed.sh "$c/scripts/ci/"
for broken in 'not json' '{}'; do
  echo "$broken" > "$c/scripts/ci/modules.json"; g add -A; g commit -q -m broken
  from HEAD~1; [ "$rc" -ne 0 ] && ok "5 a module list that is '$broken' is an error" || bad "5 a module list that is '$broken' passes, '$got'"
  plan; [ "$rc" -ne 0 ] && ok "5 and stops the workflow" || bad "5 the workflow goes on with it: $got"
  (cd "$c" && bash scripts/ci/run-changed.sh) >/dev/null 2>&1 && bad "5 run-changed.sh passes with it" || ok "5 and fails run-changed.sh"
done
grep -qF '".github/workflows/modules.yml"' .github/workflows/modules.yml && ok "5 the workflow starts when it is changed itself" || bad "5 a change to the workflow does not start it"

# a program that refuses, on a node that is there
printf '#!/bin/sh\ncat >/dev/null\nexit "$STUB_LOGS"\n' > "$tmp/bin/entropa-platinum"; chmod +x "$tmp/bin/entropa-platinum"
mkdir "$tmp/evidence"; echo key > "$tmp/evidence/evidence.key"
for logs in 0 1; do
  said="$(STUB_LOGS=$logs EVIDENCE_DIR="$tmp/evidence" PATH="$tmp/bin:$PATH" bash scripts/deploy-evidence.sh "a deploy" 2>&1 >"$tmp/out")"; rc=$?
  want=$([ $logs = 0 ] || echo "(receipt not recorded)")
  { [ $rc -eq 0 ] && [ ! -s "$tmp/out" ] && [ "$said" = "$want" ]; } && ok "7 a deploy goes on, and says '$want'" || bad "7 a deploy whose program ends with $logs: exit $rc, said '$said'"
done
exit $fail
