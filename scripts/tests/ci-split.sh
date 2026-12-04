#!/usr/bin/env bash
# CI-SPEED lever C: pull requests run the heavy suites reduced; the scheduled run keeps the full proof. Required in .github/workflows/ci.yml:
# 1. the top-level env sets each size knob below its full count and passes it into the container (IN_DEV_PASS_ENV);
# 2. a scheduled job `full-tests` runs scripts/check.sh with every knob set to "" (empty = full size);
# 3. the coverage job runs only on the schedule;
# 4. every job has timeout-minutes.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
out="$(python3 - <<'PY'
import re
lines = open(".github/workflows/ci.yml").read().split("\n")
KNOBS = {"AT_BATTERY_PER_CLASS": 300, "INCREMENTAL_BIG_APPENDS": 3000, "HARDENING_CASES": 400000, "TRY_CONTRACT_CALLS": 20000}
def block(start_re, indent):
    out, on = [], False
    for l in lines:
        if re.match(start_re, l): on = True; continue
        if on:
            if l.strip() and len(l) - len(l.lstrip()) <= indent and not l.lstrip().startswith("#"): break
            out.append(l)
    return out
top = block(r"^env:\s*$", 0)
def val(blk, k):
    for l in blk:
        m = re.match(r'^\s+%s:\s*"?([^"#]*?)"?\s*(#.*)?$' % k, l)
        if m: return m.group(1).strip()
    return None
passed = val(top, "IN_DEV_PASS_ENV") or ""
for k, full in KNOBS.items():
    v = val(top, k)
    print(f"top {k} {'ok' if v and v.isdigit() and 0 < int(v) < full else 'bad:' + str(v)}")
    print(f"pass {k} {'ok' if k in passed.split() else 'bad'}")
jobs = {}
cur = None
for l in block(r"^jobs:\s*$", 0):
    m = re.match(r"^  ([\w-]+):\s*$", l)
    if m: cur = m.group(1); jobs[cur] = []; continue
    if cur: jobs[cur].append(l)
for j, body in jobs.items():
    print(f"timeout {j} {'ok' if any(re.match(r'^    timeout-minutes:\s*\d+', l) for l in body) else 'bad'}")
sched = lambda body: any(re.match(r"^    if:\s*github\.event_name == 'schedule'", l) for l in body)
print(f"coverage-scheduled {'ok' if 'coverage' in jobs and sched(jobs['coverage']) else 'bad'}")
ft = jobs.get("full-tests")
if not ft:
    print("full-tests bad:missing")
else:
    print(f"full-tests-scheduled {'ok' if sched(ft) else 'bad'}")
    print(f"full-tests-runs-check {'ok' if any('scripts/check.sh' in l for l in ft) else 'bad'}")
    env = []
    on = False
    for l in ft:
        if re.match(r"^    env:\s*$", l): on = True; continue
        if on:
            if re.match(r"^    \S", l): on = False; continue
            env.append(l)
    for k in KNOBS:
        print(f"full-tests-unsets {k} {'ok' if val(env, k) == '' else 'bad:' + str(val(env, k))}")
PY
)"
while read -r line; do
  case "$line" in *" ok") ok "$line";; *) bad "$line";; esac
done <<< "$out"
exit $fail
