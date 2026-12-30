#!/usr/bin/env bash
# CI-SPLIT: the pull request gate runs as parallel jobs, with nothing lowered and nothing dropped. Required:
#  1. scripts/check.sh takes a stage (lint, test, test-all); with no stage it runs every stage, as before;
#  2. its stages together run every command of the gate: fmt --check, clippy (default and --all-features, -D warnings),
#     test --workspace (default and --all-features), doc (-D warnings), deny, audit; the lint stage runs every guard script;
#  3. .github/workflows/ci.yml has jobs check-lint, check-test and check-test-all running check.sh with those stages, each
#     with the free-disk step and timeout-minutes, and a job `check` that needs all three (the name a watcher looks for),
#     always runs, and fails unless each of the three succeeded (a skipped required check would count as passed);
#  4. the scheduled full-tests job still runs check.sh with no stage (the full proof);
#  5. the top-level case caps and IN_DEV_PASS_ENV are exactly the values pinned below (a change to them is a bar change);
#  6. nothing lets a failing part pass: no continue-on-error and no env (a case cap set again) anywhere in the three jobs or the
#     aggregate, no if: on a job or on its check.sh step (another step may only be if: always()), the aggregate's run block is
#     exactly its three result tests, and every command and guard above is on a line of check.sh that is not a comment.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
C=scripts/check.sh
W=.github/workflows/ci.yml
# check.sh without its comment lines: a command commented out is not run
live="$(grep -vE '^[[:space:]]*#' "$C")"
grep -qE '^stage="?\$\{1:-all\}"?' <<< "$live" && ok "check.sh takes a stage, all by default" || bad "check.sh does not take a stage (stage=\${1:-all})"
for s in lint test test-all; do
  grep -qE "(^|[^a-z-])$s\)" <<< "$live" && ok "check.sh has the stage $s" || bad "check.sh has no stage $s"
done
for cmd in 'cargo fmt --all -- --check' \
           'cargo clippy --workspace --all-targets --locked -- -D warnings' \
           'cargo test --workspace --locked' \
           'cargo clippy --workspace --all-targets --all-features --locked -- -D warnings' \
           'cargo test --workspace --all-features --locked' \
           'RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked' \
           'cargo deny check' 'cargo audit'; do
  grep -qF -- "$cmd" <<< "$live" && ok "check.sh runs: $cmd" || bad "check.sh no longer runs: $cmd"
done
# every guard script of the gate (today's list, pinned) is still run by check.sh
for g in check-site-links windows-names gitattributes-lf cfg-unix no-urandom-keys cfg-unix-tests ci-browser-verifier \
         actions-pinned approval-vectors served-pages-safe no-urandom no-unsafe-outside-winsec winsec-publishable ci-platforms \
         keys-unix-tests no-faults-in-release no-faults-in-release-cases store-file-writes store-file-writes-cases \
         container-limits container-caps mutants-speed mutants-output-dir fuzz-locks-agree build-admin-ui-retry \
         gitignore-baseline public-guard-names governance-checks public-gitignore vendor-optional ci-case-caps ci-quality ci-triggers \
         ci-deps-opt ci-knobs ci-split ci-disk detector-pinned-only ci-check-split verify-only-build release-needs-reviewer; do
  grep -qE "scripts/(tests/)?$g\.sh" <<< "$live" && ok "check.sh runs the guard $g" || bad "check.sh does not run the guard $g"
done
grep -q 'scripts/preflight-if-vendored.sh' <<< "$live" && ok "check.sh runs the vendored preflight" || bad "check.sh does not run the vendored preflight"
out="$(python3 - "$W" <<'PY'
import re, sys
lines = open(sys.argv[1]).read().split("\n")
def block(start, indent):
    out, on = [], False
    for l in lines:
        if re.match(start, l): on = True; continue
        if on:
            if l.strip() and len(l) - len(l.lstrip()) <= indent and not l.lstrip().startswith("#"): break
            out.append(l)
    return out
top = block(r"^env:\s*$", 0)
def val(k):
    for l in top:
        m = re.match(r'^\s+%s:\s*"([^"]*)"' % k, l)
        if m: return m.group(1)
    return None
PIN = {"AT1_CASES": "1000", "AT2_CASES": "2000", "AT3_CASES": "2000", "EG1_CASES": "2000", "H13_CASES": "2000",
       "H1_CASES": "2000", "DLP_CASES": "2000", "WTP_CASES": "2000", "ENTROPA_REQUIRE_TOOLS": "1",
       "AT_BATTERY_PER_CLASS": "30", "INCREMENTAL_BIG_APPENDS": "300", "HARDENING_CASES": "20000",
       "TRY_CONTRACT_CALLS": "2000", "CRASH_CASES": "100", "STATE_CASES": "16",
       "IN_DEV_PASS_ENV": "AT1_CASES AT2_CASES AT3_CASES EG1_CASES H13_CASES H1_CASES DLP_CASES WTP_CASES ENTROPA_REQUIRE_TOOLS AT_BATTERY_PER_CLASS INCREMENTAL_BIG_APPENDS HARDENING_CASES TRY_CONTRACT_CALLS CRASH_CASES STATE_CASES"}
for k, v in PIN.items():
    print(f"env {k} {'ok' if val(k) == v else 'bad:' + str(val(k))}")
jobs, cur = {}, None
for l in block(r"^jobs:\s*$", 0):
    m = re.match(r"^  ([\w-]+):\s*$", l)
    if m: cur = m.group(1); jobs[cur] = []; continue
    if cur: jobs[cur].append(l)
for j, stage in [("check-lint", "lint"), ("check-test", "test"), ("check-test-all", "test-all")]:
    b = "\n".join(jobs.get(j, []))
    print(f"job {j} {'ok' if j in jobs else 'bad:missing'}")
    print(f"stage {j} {'ok' if re.search(r'scripts/check\.sh\s+' + re.escape(stage) + r'\s*$', b, re.M) else 'bad'}")
    print(f"disk {j} {'ok' if 'scripts/ci-free-disk.sh' in b else 'bad'}")
    print(f"timeout {j} {'ok' if re.search(r'^    timeout-minutes:\s*\d+', b, re.M) else 'bad'}")
    print(f"pull_request {j} {'ok' if 'if:' not in b.split('steps:')[0] else 'bad:conditional'}")
    print(f"continue-on-error {j} {'ok' if 'continue-on-error' not in b else 'bad'}")
    own_env = re.search(r"^\s+env:", b, re.M)
    print(f"own-env {j} {'bad:sets_env' if own_env else 'ok'}")
    # the steps: the check.sh step has no if:, another step may only run always()
    steps = re.split(r"^      - ", b.split("steps:", 1)[-1], flags=re.M)[1:]
    gate = [st for st in steps if "scripts/check.sh" in st]
    print(f"gate-step {j} {'ok' if len(gate) == 1 and 'if:' not in gate[0] else 'bad:conditional or not one'}")
    other_ifs = [l.strip() for st in steps if st not in gate for l in st.split(chr(10)) if l.strip().startswith('if:')]
    print(f"other-steps {j} {'ok' if all(x == 'if: always()' for x in other_ifs) else 'bad:' + ';'.join(other_ifs).replace(' ', '_')}")
agg = "\n".join(jobs.get("check", []))
need = re.search(r"needs:\s*\[([^\]]*)\]", agg)
names = {n.strip() for n in need.group(1).split(",")} if need else set()
print(f"aggregate check {'ok' if {'check-lint', 'check-test', 'check-test-all'} <= names else 'bad:' + str(sorted(names))}")
print(f"aggregate-runs-nothing check {'ok' if 'check.sh' not in agg else 'bad'}")
# a job whose needs failed is skipped, and a skipped required check counts as passed: the aggregate must always run and fail
# unless every part succeeded
print(f"aggregate-always check {'ok' if re.search(r'^    if:\s*always\(\)', agg, re.M) else 'bad'}")
print(f"aggregate-continue check {'ok' if 'continue-on-error' not in agg else 'bad'}")
agg_env = re.search(r"^\s+env:", agg, re.M)
print(f"aggregate-env check {'bad' if agg_env else 'ok'}")
# the run block is exactly the three result tests, nothing before, after or appended to them
run = re.search(r"^        run: \|\n((?:          .*\n?)+)", agg, re.M)
body = [l.strip() for l in run.group(1).split(chr(10)) if l.strip()] if run else []
want = ['test "${{ needs.%s.result }}" = success' % j for j in ("check-lint", "check-test", "check-test-all")]
print(f"aggregate-tests check {'ok' if body == want else 'bad:not_exactly_the_three_tests'}")
print(f"aggregate-steps check {'ok' if agg.count(chr(10) + '      - ') == 1 else 'bad:not_one_step'}")
for j in ("check-lint", "check-test", "check-test-all"):
    print(f"aggregate-result {j} {'ok' if re.search(r'needs\.' + re.escape(j) + r'\.result', agg) else 'bad'}")
full = "\n".join(jobs.get("full-tests", []))
print(f"full-tests nostage {'ok' if re.search(r'scripts/check\.sh\s*$', full, re.M) else 'bad'}")
PY
)"
while read -r kind what res; do
  [ "$res" = ok ] && ok "$kind $what" || bad "$kind $what ($res)"
done <<< "$out"
exit $fail
