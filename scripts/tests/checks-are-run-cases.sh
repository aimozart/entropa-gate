#!/usr/bin/env bash
# Cases for scripts/tests/checks-are-run.sh on a small made-up tree: a check counts as run only where its name is the command that
# is run, not where it is only mentioned.
set -uo pipefail
guard="$(cd "$(dirname "$0")" && pwd)/checks-are-run.sh"
W="$(mktemp -d "${TMPDIR:-/tmp}/checks-are-run.XXXXXX")"
fail=0; n=0
# $1 what, $2 yes|no (is x.sh run), $3 the step in the workflow, $4 the text of scripts/check.sh
case_() {
  n=$((n + 1)); local d="$W/$n" got
  mkdir -p "$d/.github/workflows" "$d/scripts/tests" "$d/scripts/ci"
  printf 'jobs:\n  a:\n    steps:\n%s\n' "$3" > "$d/.github/workflows/w.yml"
  printf '#!/usr/bin/env bash\n%s\n' "$4" > "$d/scripts/check.sh"
  echo 'exit 0' > "$d/scripts/tests/x.sh"
  if bash "$guard" "$d" >/dev/null 2>&1; then got=yes; else got=no; fi
  if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: run=$got, should be $2"; fail=1; fi
}
gate='      - run: scripts/check.sh lint'
case_ "a line of the gate" yes "$gate" 'scripts/tests/x.sh'
case_ "with a variable before it and an argument" yes "$gate" 'A=1 B="2 3" scripts/tests/x.sh arg'
case_ "through bash, after another command" yes "$gate" 'cd . && bash "$ROOT/scripts/tests/x.sh" || exit 1'
case_ "under a condition" yes "$gate" 'if ! scripts/tests/x.sh; then exit 1; fi'
case_ "inside a substitution" yes "$gate" 'out="$(timeout 60 scripts/tests/x.sh 2>&1)"'
case_ "in a script given to bash over several lines" yes "$gate" "in_dev bash -ec '
  scripts/tests/x.sh
'"
case_ "a step of one line" yes '      - run: scripts/tests/x.sh' ''
case_ "a step of several lines" yes '      - name: n
        run: |
          set -e
          scripts/tests/x.sh | tee log' ''
case_ "a folded step" yes '      - name: n
        run: >-
          python3 -B
          scripts/tests/x.sh' ''
case_ "nowhere" no "$gate" ''
case_ "a comment line" no "$gate" '# scripts/tests/x.sh'
case_ "a comment at the end of a line" no "$gate" 'true # scripts/tests/x.sh'
case_ "a comment at the end of a step" no '      - run: true # scripts/tests/x.sh' ''
case_ "the title of a step" no '      - name: scripts/tests/x.sh
        run: true' ''
case_ "an echo" no "$gate" 'echo scripts/tests/x.sh'
case_ "an echo of a quoted command" no "$gate" 'echo "first; scripts/tests/x.sh"'
case_ "a printf" no "$gate" "printf '%s\n' 'scripts/tests/x.sh'"
case_ "an argument of another command" no "$gate" 'grep -q y scripts/tests/x.sh'
case_ "the text of a here-document" no "$gate" "cat > f <<'EOF'
scripts/tests/x.sh
EOF"
# a check that is run, but whose failure is thrown away, is refused as well: "yes" is a result that counts, "no" one that does not
case_ "continue-on-error on the step" no '      - run: scripts/tests/x.sh
        continue-on-error: true' ''
case_ "continue-on-error on the job, after the steps" no '      - run: scripts/tests/x.sh
    continue-on-error: true' ''
case_ "continue-on-error as an expression" no '      - continue-on-error: ${{ github.event_name == '"'push'"' }}
        run: scripts/tests/x.sh' ''
case_ "continue-on-error in quotes, with a space" no '      - run: scripts/tests/x.sh
        "continue-on-error" : true' ''
case_ "continue-on-error in braces" no '      - {run: "true", continue-on-error: true}
      - run: scripts/tests/x.sh' ''
case_ "continue-on-error on another step" no '      - run: "true"
        continue-on-error: true
      - run: scripts/tests/x.sh' ''
case_ "continue-on-error in a comment" yes '      # no continue-on-error: here
      - run: scripts/tests/x.sh # continue-on-error: true' ''
case_ "|| true in a step" no '      - run: scripts/tests/x.sh || true' ''
case_ "|| : in a step of several lines" no '      - run: |
          scripts/tests/x.sh || :' ''
case_ "|| true after the gate itself" no '      - run: scripts/check.sh lint || true' 'scripts/tests/x.sh'
case_ "|| true in the gate" no "$gate" 'scripts/tests/x.sh || true'
case_ "||true without a space" no "$gate" 'scripts/tests/x.sh||true'
case_ "|| : before a semicolon" no "$gate" 'scripts/tests/x.sh || :; echo done'
case_ "|| true after a pipe" no "$gate" 'scripts/tests/x.sh | tee log || true'
case_ "|| true after a group" no "$gate" '{ scripts/tests/x.sh; } || true'
case_ "|| true on the next line" no "$gate" 'scripts/tests/x.sh ||
  true'
case_ "|| true after a continued line" no "$gate" 'scripts/tests/x.sh \
  || true'
case_ "|| true in a script given to bash" no "$gate" "in_dev bash -ec 'scripts/tests/x.sh || true'"
case_ "|| exit 0" no "$gate" 'scripts/tests/x.sh || exit 0'
case_ "|| true in a comment" yes "$gate" 'scripts/tests/x.sh # never || true'
case_ "|| true on another line" yes "$gate" 'rm -f log || true
scripts/tests/x.sh'
case_ "|| true in a quoted text" yes "$gate" 'scripts/tests/x.sh "a || true"'
case_ "|| and a failure" yes "$gate" 'scripts/tests/x.sh || { echo no; exit 1; }'
echo "RESULT: $n cases, scratch $W"
exit $fail
