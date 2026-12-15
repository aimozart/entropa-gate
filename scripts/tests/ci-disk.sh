#!/usr/bin/env bash
# The CI jobs that run scripts/check.sh build the whole workspace twice (default and all features) plus docs on a hosted runner with
# little free disk. Static checks:
#  1. every job that runs scripts/check.sh runs scripts/ci-free-disk.sh in an earlier step (before any cargo run);
#  2. every such job ends with a step that runs even after a failure (if: always()) and prints the free disk and the size of target/;
#  3. scripts/ci-free-disk.sh prints the free disk before and after, removes only listed preinstalled toolchain directories, and does
#     nothing outside a GitHub Actions runner (a local run never removes anything);
#  4. the dev profile (debug and test builds) keeps line tables only, not full debug info.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
W=.github/workflows/ci.yml
out="$(python3 - "$W" <<'PY'
import re, sys
lines = open(sys.argv[1]).read().split("\n")
# jobs: the lines under "jobs:" split at two-space keys; steps: split at "      - "
jobs, cur, on = {}, None, False
for l in lines:
    if re.match(r"^jobs:\s*$", l): on = True; continue
    if not on: continue
    if l.strip() and not l.startswith(" ") and not l.startswith("#"): break
    m = re.match(r"^  ([\w-]+):\s*$", l)
    if m: cur = m.group(1); jobs[cur] = []; continue
    if cur: jobs[cur].append(l)
n = 0
for name, body in jobs.items():
    steps, st = [], None
    for l in body:
        if re.match(r"^      - ", l): st = [l]; steps.append(st); continue
        if st is not None and (l.startswith("        ") or not l.strip()): st.append(l); continue
        if l.strip() and not l.startswith("      "): st = None
    text = ["\n".join(s) for s in steps]
    idx = [i for i, t in enumerate(text) if "scripts/check.sh" in t]
    if not idx: continue
    n += 1
    first = idx[0]
    free = [i for i, t in enumerate(text) if "scripts/ci-free-disk.sh" in t]
    print(f"{name}-frees-disk-before-check {'ok' if free and free[0] < first else 'bad'}")
    last = text[-1] if text else ""
    good = len(text) - 1 > first and re.search(r"^\s+(- )?if:\s*always\(\)\s*$", last, re.M) and "df " in last and "du " in last and "target" in last
    print(f"{name}-reports-disk-at-end {'ok' if good else 'bad'}")
print(f"jobs-with-check {'ok' if n >= 1 else 'bad'}")
PY
)"
while read -r k v; do [ "$v" = ok ] && ok "$k" || bad "$k ($v)"; done <<< "$out"
S=scripts/ci-free-disk.sh
if [ -f "$S" ]; then
  grep -qE '^\s*\[ "\$\{GITHUB_ACTIONS:-\}" = true \] \|\| \{' "$S" && ok "3 the free-disk script does nothing outside GitHub Actions" || bad "3 the free-disk script has no GitHub Actions check"
  [ "$(grep -c 'df -h' "$S")" -ge 2 ] && ok "3 it prints the free disk before and after" || bad "3 it does not print the free disk twice"
  bad_rm="$(grep -E '\brm\b' "$S" | grep -vE '^\s*#' | grep -vE 'sudo rm -rf -- "\$d"' || true)"
  [ -z "$bad_rm" ] && ok "3 its only removal is of the listed directories" || bad "3 other removals: $bad_rm"
  ( unset GITHUB_ACTIONS; bash "$S" >/dev/null 2>&1 ) && ok "3 a local run exits cleanly" || bad "3 a local run fails"
else
  bad "3 $S is missing"
fi
v="$(python3 - <<'PY'
import tomllib
p = tomllib.load(open("Cargo.toml", "rb")).get("profile", {}).get("dev", {})
print(p.get("debug", "unset"))
PY
)"
[ "$v" = line-tables-only ] && ok "4 the dev profile keeps line tables only" || bad "4 the dev profile debug setting is $v"
exit $fail
