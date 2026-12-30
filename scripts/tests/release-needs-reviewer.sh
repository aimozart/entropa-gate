#!/usr/bin/env bash
# Guard: a workflow that can publish to crates.io does so only after a person said yes. GitHub asks that person only when the
# environment `release` has the rule for it; an environment that is missing is made on the spot, without rules. So every job that
# can mint a publish token uses that environment and needs a job that asks GitHub for the rule and refuses without it.
# The same job refuses what is not on main: a run started by hand from another branch, a tag on a commit that is not in main.
# First the cases of scripts/release-needs-reviewer.sh (its input is GitHub's answer) and of scripts/release-from-main.sh (a
# throwaway repository), then the workflows.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
who='{"type":"User","reviewer":{"login":"someone"}}'
answer() { printf '{"id":1,"name":"%s","can_admins_bypass":true,"protection_rules":[%s]}' "$1" "$2"; }
try() { # want(0 go on, 1 refuse) what json
  local rc=0; printf '%s' "$3" | scripts/release-needs-reviewer.sh release >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq "$1" ] && ok "$2" || bad "$2: exit $rc, wanted $1"
}
rule() { printf '{"id":2,"type":"required_reviewers","prevent_self_review":false,"reviewers":[%s]}' "$1"; }
try 0 "a reviewer is set" "$(answer release "$(rule "$who")")"
try 0 "a reviewer beside another rule" "$(answer release "{\"id\":3,\"type\":\"branch_policy\"},$(rule "$who")")"
try 1 "no rule at all" "$(answer release '')"
try 1 "only a rule about branches" "$(answer release '{"id":3,"type":"branch_policy"}')"
try 1 "only a waiting time" "$(answer release '{"id":3,"type":"wait_timer","wait_timer":30}')"
try 1 "the rule without a person" "$(answer release "$(rule '')")"
try 1 "another environment" "$(answer staging "$(rule "$who")")"
try 1 "the environment is missing" '{"message":"Not Found","status":"404"}'
try 1 "an empty answer" ''
try 1 "an answer that is not JSON" 'Service unavailable'
try 1 "a list" "[$(answer release "$(rule "$who")")]"
try 1 "rules that are no list" '{"name":"release","protection_rules":"required_reviewers"}'
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
from_main="$PWD/scripts/release-from-main.sh"
g() { git -C "$T/origin" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@" >/dev/null 2>&1; }
git init -q -b main "$T/origin"; g commit --allow-empty -m one; g tag v0.0.1; g commit --allow-empty -m two; g tag -a v0.0.2 -m two
g checkout -b side; g commit --allow-empty -m three; g tag v0.0.3; g checkout main
git clone -q "$T/origin" "$T/all" 2>/dev/null; git clone -q --depth 1 --branch v0.0.1 "file://$T/origin" "$T/shallow" 2>/dev/null
from() { # want what kind ref repository checkout
  local rc=0; git -C "$5" checkout -q "$6" 2>/dev/null || { bad "$2: setup"; return; }
  (cd "$5" && GITHUB_REF="$4" "$from_main" "$3") >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq "$1" ] && ok "$2" || bad "$2: exit $rc, wanted $1"
}
from 0 "by hand from main" branch refs/heads/main "$T/all" main
from 1 "by hand from another branch" branch refs/heads/side "$T/all" origin/side
from 1 "by hand from a branch with main in its name" branch refs/heads/x/main "$T/all" main
from 1 "by hand from a tag" branch refs/tags/v0.0.2 "$T/all" v0.0.2
from 1 "by hand from a tag named main" branch refs/tags/main "$T/all" v0.0.2
from 0 "a tag on the newest commit of main" tag refs/tags/v0.0.2 "$T/all" v0.0.2
from 0 "a tag on an older commit of main" tag refs/tags/v0.0.1 "$T/all" v0.0.1
from 1 "a tag on a commit that is not in main" tag refs/tags/v0.0.3 "$T/all" v0.0.3
from 1 "a branch where a tag is wanted" tag refs/heads/main "$T/all" main
from 1 "the tag named is not what is checked out" tag refs/tags/v0.0.3 "$T/all" main
from 1 "main is not there to compare with" tag refs/tags/v0.0.1 "$T/shallow" v0.0.1
from 1 "no ref given" branch "" "$T/all" main
from 1 "neither branch nor tag asked for" other refs/heads/main "$T/all" main
python3 - .github/workflows/*.yml <<'PY' || fail=1
import re, sys

def jobs(text):
    """The jobs of a workflow: name -> its lines without comments, by indentation."""
    found, on, name = {}, False, None
    for line in text.split("\n"):
        line = re.sub(r"(^|\s)#.*$", "", line).rstrip()
        if re.match(r"^\S", line):
            on = line == "jobs:"
            continue
        m = re.match(r"^  ([\w-]+):$", line)
        if on and m:
            name = m.group(1)
            found[name] = []
        elif on and name and line:
            found[name].append(line)
    return found

CHECK = 'gh api "repos/$GITHUB_REPOSITORY/environments/release" | scripts/release-needs-reviewer.sh release'

def wrong(text):
    """What is missing from a workflow in which a job can mint a publish token (or which may do so for all its jobs)."""
    out, found = [], jobs(text)
    head = re.split(r"^jobs:", text, maxsplit=1, flags=re.M)[0]
    if re.search(r"^\s+id-token:\s*write|^permissions:\s*write-all", head, re.M):
        out.append("every job may mint a token")
    for name, lines in found.items():
        body = "\n".join(lines)
        if not re.search(r"id-token:\s*write|write-all|CARGO_REGISTRY_TOKEN|cargo publish(?!.*--dry-run)", body):
            continue
        if not re.search(r"^    environment: release$", body, re.M):
            out.append(f"{name}: not in the environment release")
        if re.search(r"^    if:", body, re.M):
            out.append(f"{name}: a condition can start it although the job before it refused")
        m = re.search(r"^    needs: ([\w-]+)$", body, re.M)
        before = "\n".join(found.get(m.group(1), [])) if m else ""
        if not re.search(r"^\s+(?:- )?run: " + re.escape(CHECK) + "$", before, re.M):
            out.append(f"{name}: does not need a job that asks for the reviewer")
        kind = "tag" if re.search(r"^    tags:", head, re.M) else "branch"
        if not re.search(r"^\s+(?:- )?run: scripts/release-from-main\.sh " + kind + "$", before, re.M):
            out.append(f"{name}: does not need a job that refuses what is not on main (as {kind})")
        if kind == "tag" and not re.search(r"^\s+fetch-depth: 0$", before, re.M):
            out.append(f"{name}: the job that asks has no history to compare with")
        if re.search(r"continue-on-error|^    if:|^\s+if:", before, re.M):
            out.append(f"{name}: the job that asks can be skipped or fail unseen")
    return out

good = f"on: push\njobs:\n  ask:\n    steps:\n      - run: scripts/release-from-main.sh branch\n      - run: {CHECK}\n  publish:\n    needs: ask\n    environment: release\n    permissions:\n      id-token: write\n"
cases = [("a good one", good, 0), ("without needs", good.replace("    needs: ask\n", ""), 1),
         ("without the environment", good.replace("    environment: release\n", ""), 1),
         ("the question left out", good.replace(CHECK, "true"), 1),
         ("the question may fail", good.replace("    steps:\n", "    continue-on-error: true\n    steps:\n", 1), 1),
         ("published whatever happens", good.replace("    needs: ask\n", "    needs: ask\n    if: always()\n"), 1),
         ("a token for all jobs", good.replace("jobs:\n", "permissions:\n  id-token: write\njobs:\n"), 1),
         ("from any branch", good.replace("      - run: scripts/release-from-main.sh branch\n", ""), 1),
         ("a tag taken for a branch", good.replace("on: push\n", "on:\n  push:\n    tags:\n      - v1\n"), 1),
         ("only in a comment", good.replace("    needs: ask\n", "    # needs: ask\n"), 1)]
fails = 0
for what, text, want in cases:
    got = wrong(text)
    fails += (len(got) > 0) != (want > 0)
    print(("ok   " if (len(got) > 0) == (want > 0) else "FAIL ") + f"self-test, {what}: {got}")
seen = []
for path in sys.argv[1:]:
    text = open(path).read()
    if re.search(r"crates-io-auth-action|CARGO_REGISTRY_TOKEN", text):
        seen.append(path)
        got = wrong(text)
        fails += len(got)
        print(("FAIL " if got else "ok   ") + f"{path}: {got or 'publishes only after the reviewer'}")
if len(seen) < 2:
    fails += 1
    print(f"FAIL fewer publishing workflows than there were: {seen}")
sys.exit(1 if fails else 0)
PY
[ "$fail" -eq 0 ] && echo "ok release-needs-reviewer" || { echo "FAIL release-needs-reviewer"; exit 1; }
