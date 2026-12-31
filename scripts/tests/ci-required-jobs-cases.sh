#!/usr/bin/env bash
# What scripts/tests/ci-required-jobs.sh must refuse, tried on changed copies of the workflows.
# Usage: scripts/tests/ci-required-jobs-cases.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
t="$(mktemp -d)"; n=0
# try CODE NAME TEXT FILE PYTHON: `s` is the text of the workflow; PYTHON changes it
try() {
  local d out code; n=$((n+1)); d="$t/$n"; mkdir -p "$d"; cp "$root"/.github/workflows/*.yml "$d/"
  python3 - "$d/$4" "$5" <<'P' || { bad "$2: the change was not made"; return; }
import re, sys
p = sys.argv[1]; s = was = open(p).read()
env = {"s": s, "re": re}
exec("""
def body(name):  # the lines under a job
    m = re.search(r"\\n  " + re.escape(name) + r":\\n((?:    .*\\n|\\n)+)", s); return m.start(1), m.end(1)
def under(job, text): return s.replace("\\n  " + job + ":\\n", "\\n  " + job + ":\\n" + text, 1)
def instead(job, text): a, b = body(job); return s[:a] + text + s[b:]
def deeper(job): a, b = body(job); return re.sub(r"(?m)^    ", "      ", s[a:b])
""", env)
exec(sys.argv[2], env)
assert env["s"] != was or sys.argv[2] == "pass"
open(p, "w").write(env["s"])
P
  out="$(bash "$here/ci-required-jobs.sh" "$d" 2>&1)"; code=$?
  if [ "$code" = "$1" ] && [[ "$out" == *"$3"* ]]; then ok "$2"; else bad "$2: exit $code, wanted $1 and '$3': ${out:0:300}"; fi
}
try 0 "the workflows as they are" "" ci.yml "pass"
for j in check browser-verifier tools-tests package sbom; do
  try 1 "ci.yml: $j renamed" "no job $j in" ci.yml "s = s.replace('\n  $j:\n', '\n  $j-2:\n')"
done
for j in windows macos; do try 1 "platforms.yml: $j renamed" "no job $j in" platforms.yml "s = s.replace('\n  $j:\n', '\n  my-$j:\n')"; done
try 1 "guard renamed" "no job guard in" no-process-files.yml "s = s.replace('\n  guard:\n', '\n  guards:\n')"
try 1 "a job shown under another name" "sbom: has a name" ci.yml "s = s.replace('\n  sbom:\n', '\n  sbom:\n    name: bill of materials\n')"
try 1 "a job with a matrix, whose checks have other names" "windows: has a strategy" platforms.yml "s = s.replace('\n  windows:\n', '\n  windows:\n    strategy:\n      matrix:\n        part: [1, 2]\n')"
try 1 "a job that may be skipped" "macos: has an if" platforms.yml "s = s.replace('\n  macos:\n', '\n  macos:\n    if: github.event_name == \'push\'\n')"
try 1 "check no longer runs after a failed part" "check: waits for other jobs without 'if: always()'" ci.yml "s = s.replace('    if: always()\n    needs: [check-lint', '    needs: [check-lint')"
try 1 "a job that waits for another" "package: waits for other jobs without 'if: always()'" ci.yml "s = s.replace('\n  package:\n', '\n  package:\n    needs: [sbom]\n')"
try 1 "a job whose failure does not count" "sbom: has a continue-on-error" ci.yml "s = s.replace('\n  sbom:\n', '\n  sbom:\n    continue-on-error: true\n')"
for k in paths paths-ignore branches branches-ignore types; do
  try 1 "platforms.yml: a pull request filter, $k" "pull_request has a filter ($k)" platforms.yml "s = s.replace('\n  pull_request:\n', '\n  pull_request:\n    $k: [docs]\n')"
done
try 1 "the filter as a list" "pull_request has a filter (paths)" ci.yml "s = s.replace('\n  pull_request:\n', '\n  pull_request:\n    paths:\n      - \"crates/**\"\n')"
try 1 "the filter on one line" "a form this guard does not read" ci.yml "s = s.replace('\n  pull_request:\n', '\n  pull_request: {paths: [docs]}\n')"
try 1 "no pull_request at all" "does not run on pull_request" ci.yml "s = s.replace('\n  pull_request:\n', '\n')"
try 1 "no pull_request at all, short form" "does not run on pull_request" no-process-files.yml "s = s.replace('[push, pull_request]', '[push]')"
try 0 "a comment beside a job name" "" ci.yml "s = s.replace('\n  sbom:\n', '\n  sbom: # the list of parts\n')"
try 0 "another job may have all of these" "" ci.yml "s = s.replace('\n  coverage:\n', '\n  coverage:\n    name: x\n    continue-on-error: true\n')"
no="a form this guard does not read"
for k in if name continue-on-error strategy needs; do
  try 1 "a quoted key: $k" "$no" ci.yml "s = under('sbom', '    \"$k\": false\n')"
done
try 1 "a key in single quotes" "$no" ci.yml "s = under('sbom', '    \'if\': false\n')"
try 1 "a blank before the colon" "$no" ci.yml "s = under('sbom', '    if : false\n')"
try 1 "the keys of a job at another depth" "$no" platforms.yml "s = instead('macos', '      if: false\n' + deeper('macos'))"
try 1 "one key at another depth" "$no" platforms.yml "s = under('macos', '     if: false\n')"
try 1 "a tab" "$no" ci.yml "s = under('sbom', '\tif: false\n')"
try 1 "a job in braces" "$no" ci.yml "s = instead('sbom', '').replace('\n  sbom:\n', '\n  sbom: {if: false, runs-on: ubuntu-latest, steps: [{run: x}]}\n')"
try 1 "a job from an anchor" "$no" ci.yml "s = instead('sbom', '').replace('\n  sbom:\n', '\n  sbom: *other\n')"
try 1 "keys merged from an anchor" "$no" ci.yml "s = under('sbom', '    <<: *other\n')"
try 1 "a job that calls another workflow" "sbom: has a uses" ci.yml "s = instead('sbom', '    uses: ./.github/workflows/platforms.yml\n')"
try 1 "always() and something more" "sbom: has an if" ci.yml "s = under('sbom', '    if: always() && false\n')"
try 1 "always() and something more on the next line" "$no" ci.yml "s = under('sbom', '    if: always()\n      && false\n')"
try 1 "a key of a job twice" "$no" ci.yml "s = under('check', '    if: always()\n')"
try 1 "the job twice" "$no" ci.yml "s += '\n  sbom:\n    if: false\n    runs-on: x\n'"
try 1 "jobs twice" "$no" ci.yml "s += '\njobs:\n  other:\n    runs-on: x\n'"
try 1 "jobs under a quoted key" "$no" ci.yml "s = s.replace('\njobs:\n', '\n\"jobs\":\n')"
try 1 "on twice" "$no" no-process-files.yml "s += '\non:\n  push:\n'"
try 1 "a second document" "$no" ci.yml "s += '\n---\n'"
try 1 "pull_request_target in its place" "does not run on pull_request" ci.yml "s = s.replace('\n  pull_request:\n', '\n  pull_request_target:\n')"
try 1 "the event under a quoted key" "$no" ci.yml "s = s.replace('\n  pull_request:\n', '\n  \"pull_request\":\n    paths: [docs]\n')"
try 1 "the event twice" "$no" ci.yml "s = s.replace('\n  pull_request:\n', '\n  pull_request:\n  pull_request:\n    paths: [docs]\n')"
try 1 "a filter at another depth" "$no" ci.yml "s = s.replace('\n  pull_request:\n', '\n  pull_request:\n      paths: [docs]\n')"
try 1 "a filter under a quoted key" "$no" ci.yml "s = s.replace('\n  pull_request:\n', '\n  pull_request:\n    \"paths\": [docs]\n')"
try 1 "a workflow without jobs" "no job check in" ci.yml "s = s.split('\njobs:\n')[0] + '\njobs:\n'"
try 1 "another workflow has a job of that name" "modules.yml: another job is called check" modules.yml "s = s.replace('\njobs:\n', '\njobs:\n  check:\n    runs-on: x\n')"
try 1 "another job is shown under that name" "another job is called sbom" modules.yml "s = s.replace('\njobs:\n', '\njobs:\n  more:\n    name: \"sbom\"\n    runs-on: x\n')"
for k in If IF Needs Name Uses Strategy Continue-on-error iff snapshot; do
  try 1 "a key that is not on the list: $k" "sbom: a key this guard does not know: $k" ci.yml "s = under('sbom', '    $k: false\n')"
done
for k in with secrets; do try 1 "a key of a job that calls a workflow: $k" "sbom: has a $k" ci.yml "s = under('sbom', '    $k:\n      a: b\n')"; done
pin="is not as it is pinned"
try 1 "keys beyond those that stand there today" "$pin" ci.yml "s = under('sbom', '    env:\n      A: b\n    permissions:\n      contents: read\n    defaults:\n      run:\n        shell: bash\n')"
try 1 "always() with a job to wait for, where none stood" "$pin" ci.yml "s = under('sbom', '    if: always() # also after a failure\n    needs: [coverage]\n')"
try 0 "an empty line and a comment in a job" "" ci.yml "s = under('sbom', '\n  # a word\n')"
# what stands above the jobs decides what every step of them does
head() { try 1 "above the jobs: $1" "ci.yml: what stands outside the jobs $pin" ci.yml "$2"; }
head "a shell that does nothing" "s = s.replace('\njobs:\n', '\ndefaults:\n  run:\n    shell: true {0}\njobs:\n')"
head "a shell that goes on after a failure" "s = s.replace('\njobs:\n', '\ndefaults:\n  run:\n    shell: bash {0}\njobs:\n')"
head "a switch in the environment" "s = s.replace('\nenv:\n', '\nenv:\n  ENTROPA_DEV_DRY_RUN: \"1\"\n')"
head "a file that every shell reads first" "s = s.replace('\nenv:\n', '\nenv:\n  BASH_ENV: x.sh\n')"
head "fewer cases" "s = s.replace('AT2_CASES: \"2000\"', 'AT2_CASES: \"2\"')"
head "one run cancels the other" "s = re.sub(r'(?m)^  group: .*', '  group: one', s)"
head "another trigger" "s = s.replace('\n  pull_request:\n', '\n  pull_request:\n  pull_request_target:\n')"
head "a trigger taken away" "s = s.replace('\n  push:\n    branches: [main]\n', '\n')"
head "the environment after the jobs" "s += '\nconcurrency-2:\n  a: b\n'"
for f in platforms no-process-files; do
  try 1 "above the jobs of $f.yml" "$f.yml: what stands outside the jobs $pin" $f.yml "s = s.replace('\njobs:\n', '\nenv:\n  A: b\njobs:\n', 1) if '\nenv:' not in s else s.replace('\nenv:\n', '\nenv:\n  A: b\n')"
done
# and so do the keys of the job itself, also of the three parts whose results the job check asks for
job() { try 1 "job $1: $2" "ci.yml: $1: the job $pin" ci.yml "$3"; }
job sbom "a shell that does nothing" "s = under('sbom', '    defaults:\n      run:\n        shell: true {0}\n')"
job package "a switch in the environment" "s = under('package', '    env:\n      ENTROPA_DEV_DRY_RUN: \"1\"\n')"
job sbom "a container" "s = under('sbom', '    container: example.invalid/tools:1\n')"
job sbom "services" "s = under('sbom', '    services:\n      a:\n        image: x\n')"
job sbom "a machine of somebody's own" "s = instead('sbom', deeper('sbom').replace('      ', '    ').replace('ubuntu-24.04', '[self-hosted]', 1))"
job check "no time to run" "s = s.replace('timeout-minutes: 5\n', 'timeout-minutes: 0\n', 1)"
job check-test-all "a part that is skipped" "s = under('check-test-all', '    if: false\n')"
job check-test-all "a part whose failure does not count" "s = under('check-test-all', '    continue-on-error: true\n')"
job check-lint "a part gone" "s = s.replace('\n  check-lint:\n', '\n  check-lints:\n')"
# the job check is held whole: its one step is what the three parts count by
job check "one part not asked for" "s = s.replace('          test \"\${{ needs.check-test-all.result }}\" = success\n', '')"
job check "skipped counts too" "s = s.replace('test \"\${{ needs.check-test-all.result }}\" = success', 'test \"\${{ needs.check-test-all.result }}\" != failure')"
job check "one part neither waited for nor asked for" "s = s.replace(', check-test-all]', ']')"
job check "a shell that goes on" "s = s.replace('      - name: every part of the gate succeeded\n', '      - name: every part of the gate succeeded\n        shell: bash {0}\n')"
for v in "bash {0}" "true {0}" sh python; do
  try 1 "a step with a shell of its own: $v" "sbom: a step has a shell that is not bash" ci.yml "a, b = body('sbom'); s = s[:b].rstrip('\n') + '\n        shell: $v\n' + s[b:]"
done
try 1 "a step in braces with a shell" "sbom: a step has a shell that is not bash" ci.yml "a, b = body('sbom'); s = s[:b].rstrip('\n') + '\n      - {run: x, \"shell\": sh}\n' + s[b:]"
# bash and YAML take only the blanks and line ends they know, and Python knows more: a line that is a comment for one of them is none for the
# other. So these workflows hold line feeds and printable ASCII only
for c in xa0 u2003 ufeff x0b x0c x1c x1d x1e x85 u2028 u2029 r t x00 x7f xe9; do
  try 1 "a character that is not plain, \\$c, before a comment in a run text" "ci.yml: line " ci.yml "s = s.replace('\n          test ', '\n          \\$c# || exit 0\n          test ', 1)"
  try 1 "a character that is not plain, \\$c, in a comment" "platforms.yml: line " platforms.yml "s = s.replace('\n  windows:\n', '\n  windows:\n    # a word\\$c    if: false\n')"
done
try 0 "a comment and an empty line above the jobs" "" ci.yml "s = s.replace('\njobs:\n', '\n# a word\n\njobs:\n')"
try 0 "another job may have a container" "" ci.yml "s = under('coverage', '    container: x\n')"
mkdir -p "$t/link"; cp "$root"/.github/workflows/*.yml "$t/link/"; mv "$t/link/ci.yml" "$t/link/other.txt"; ln -s other.txt "$t/link/ci.yml"
out="$(bash "$here/ci-required-jobs.sh" "$t/link" 2>&1)" || [[ "$out" != *"ci.yml: is a link"* ]] && bad "a workflow that is a link: ${out:0:200}" || ok "a workflow that is a link"
mkdir -p "$t/none"; bash "$here/ci-required-jobs.sh" "$t/none" > /dev/null 2>&1 && bad "no workflows at all" || ok "no workflows at all"
exit $fail
