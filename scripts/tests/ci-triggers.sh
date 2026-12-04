#!/usr/bin/env bash
# CI-SPEED F3: a pull request must start the CI workflow once, not twice. With `push:` and `pull_request:` both unfiltered, every push to a
# pull request's branch starts two runs of every job. The workflow must run on pull_request, on push only to main (after a merge), and keep
# its nightly schedule.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
wf=.github/workflows/ci.yml
out="$(python3 - "$wf" <<'PY'
import re, sys
lines = open(sys.argv[1]).read().split('\n')
block, on = [], False
for l in lines:
    if re.match(r'^on:\s*$', l): on = True; continue
    if on:
        if re.match(r'^\S', l): break
        block.append(l)
keys = {}
cur = None
for l in block:
    m = re.match(r'^  (\w+):\s*(.*)$', l)
    if m:
        cur = m.group(1); keys[cur] = [m.group(2)]
    elif cur:
        keys[cur].append(l)
def branches(v):
    text = ' '.join(v)
    m = re.search(r'branches:\s*\[([^\]]*)\]', text)
    if m:
        return sorted(b.strip().strip('"\'') for b in m.group(1).split(',') if b.strip())
    items = [re.sub(r'^\s*-\s*', '', x).strip().strip('"\'') for x in v if re.match(r'^\s*-\s*\S', x) and 'cron' not in x]
    return sorted(items) if any('branches:' in x for x in v) else None
print('pull_request' if 'pull_request' in keys else '')
print('push=' + (','.join(branches(keys['push'])) if 'push' in keys and branches(keys['push']) is not None else ('unfiltered' if 'push' in keys else 'none')))
print('schedule' if 'schedule' in keys else '')
PY
)"
echo "$out" | grep -qx pull_request && ok "$wf runs on pull_request" || bad "$wf does not run on pull_request"
echo "$out" | grep -qx 'push=main' && ok "$wf runs on push only to main" || bad "$wf push trigger is not limited to main ($(echo "$out" | grep '^push='))"
echo "$out" | grep -qx schedule && ok "$wf keeps its nightly schedule" || bad "$wf has no schedule"
exit $fail
