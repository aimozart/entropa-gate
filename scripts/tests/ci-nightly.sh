#!/usr/bin/env bash
# Every nightly program reports by itself, so a failure of one does not hide the next. Checked without Docker:
# 1. the job `nightly` of ci.yml runs each program on a machine of its own (a matrix with fail-fast: false), the four programs are
#    there, and what a mutation run found is kept whatever the result;
# 2. scripts/mutants.sh runs the crates one after the other, each with a report of its own; a crate with missed changes does not keep
#    the next one from running, and the script still ends with a failure;
# 3. entropa-kms is tested with all its features: without them its two clients are not compiled, and every change in them counts as
#    missed;
# 4. a test's child that runs under a file size limit writes no coverage profile: the limit cuts the profile too, and one broken
#    profile ends the whole coverage run. The coverage script says how many such places it leaves out.
# A stand-in docker on PATH writes down what it is asked and fails for entropa-core; nothing is built.
# Usage: scripts/tests/ci-nightly.sh
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
job="$(awk '/^  nightly:/ {on=1; next} on && /^  [^ #]/ {exit} on {print}' .github/workflows/ci.yml)"
grep -qE '^      fail-fast: false' <<< "$job" && ok "1 one failing program does not stop the others" || bad "1 the nightly job has no fail-fast: false"
for run in 'scripts/mutants.sh entropa-core' 'scripts/mutants.sh entropa-kms' 'scripts/fuzz.sh decode_record 60' 'scripts/fuzz.sh receipt_json 60'; do
  [ "$(grep -cE "^ +run: \"?$run\"?\$" <<< "$job")" = 1 ] && ok "1 its own machine: $run" || bad "1 not one of the matrix: $run"
done
[ "$(grep -cE '^      - (name|run|uses|if):.*' <<< "$job")" -gt 0 ] && [ "$(grep -c 'run: ${{ matrix.run }}' <<< "$job")" = 1 ] \
  && ok "1 each machine runs its one program" || bad "1 the job does not run \${{ matrix.run }} once"
[ "$(grep -cE '^      - run: scripts/(mutants|fuzz)\.sh' <<< "$job")" = 0 ] && ok "1 no two programs in one list of steps" || bad "1 programs as steps after each other: a failure hides the next"
up="$(awk '/^      - / {s=""} {s=s $0 "\n"} /upload-artifact/ {on=1} on {last=s} END {printf "%s", last}' <<< "$job")"
grep -q 'if: always()' <<< "$up" && grep -q 'target/mutants' <<< "$up" && ok "1 the lists of a mutation run are kept whatever the result" || bad "1 the lists of a mutation run are not kept"

tmp="$(mktemp -d)"
mkdir -p "$tmp/root" "$tmp/bin" "$tmp/home"
cp -r scripts "$tmp/root/scripts"
printf '#!/bin/sh\n[ "$1" = run ] || exit 0\necho "$*" >> "%s/asked"\ncase "$*" in *entropa-core*) exit 2;; esac\nexit 0\n' "$tmp" > "$tmp/bin/docker"
chmod +x "$tmp/bin/docker"
: > "$tmp/asked"
HOME="$tmp/home" PATH="$tmp/bin:$PATH" bash "$tmp/root/scripts/mutants.sh" entropa-core entropa-kms > "$tmp/out" 2>&1
code=$?
[ "$(wc -l < "$tmp/asked")" = 2 ] && ok "2 one run for each crate, also after a failure" || bad "2 $(wc -l < "$tmp/asked") runs for two crates"
[ "$code" -ne 0 ] && ok "2 a failure of the first crate is the result" || bad "2 the script ended with 0 although a crate failed"
for c in core kms; do
  one="$(grep -- "--package entropa-$c" "$tmp/asked" | head -1)"
  case "$one" in *"--output /work/target/mutants/entropa-$c"*) ok "2 a report of its own: entropa-$c";; *) bad "2 no report of its own: entropa-$c";; esac
  [ -d "$tmp/root/target/mutants" ] && ok "2 the directory of the reports is there before the run ($c)" || bad "2 no target/mutants before the run ($c)"
done
one="$(grep -- '--package entropa-kms' "$tmp/asked" | grep -v entropa-core)"
case "$one" in *" --all-features "*) ok "3 entropa-kms with all its features";; *) bad "3 entropa-kms without its features: its clients are not compiled";; esac

all="$(grep -rnE 'ulimit -f' crates --include='*.rs' | grep -vE '^[^:]+:[0-9]+: *//')"
n="$(grep -c . <<< "$all")"
left="$(grep -vE 'export LLVM_PROFILE_FILE=/dev/null; .*ulimit -f' <<< "$all")"
[ "$n" -gt 0 ] && [ -z "$left" ] && ok "4 all $n children under a file size limit write no profile" || bad "4 a child under a file size limit writes a profile: $(cut -c1-120 <<< "$left" | tr '\n' ' ')"
mkdir -p "$tmp/root/admin-ui/dist"
for f in $(cut -d: -f1 <<< "$all" | sort -u); do mkdir -p "$tmp/root/$(dirname "$f")"; cp "$f" "$tmp/root/$f"; done
said="$(HOME="$tmp/home" PATH="$tmp/bin:$PATH" ENTROPA_DEV_DRY_RUN=1 bash "$tmp/root/scripts/coverage.sh" 2>&1)"
grep -q "^coverage: $n places " <<< "$said" && ok "4 the coverage run says how many places it leaves out" || bad "4 the coverage run does not say what it leaves out"
exit $fail
