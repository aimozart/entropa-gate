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
echo "RESULT: $n cases, scratch $W"
exit $fail
