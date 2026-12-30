#!/usr/bin/env bash
# A change that makes a loop run for ever is noticed only by the time running out. scripts/mutants-endless.txt names those a person
# looked at; both mutation runs (scripts/mutants.sh and the total of scripts/mutants-verdict.sh) count exactly them as noticed. Any other
# change that ran too long still fails the run, and so does a named one that did not: a slow machine must not hide a missed change.
# A stand-in for docker and cargo mutants: nothing is built and no container is started.
# Usage: scripts/tests/mutants-endless.sh
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
t="$(mktemp -d)"
mkdir -p "$t/root" "$t/bin" "$t/home"
cp -r "$here" "$t/root/scripts"
names="$t/root/scripts/mutants-endless.txt"

# ---- a list: every entry names a line of the source that holds the operator it replaces, once, inside a function that is there, under a
# comment that says why the loop never ends. A line that moved is refused, and a person puts it right: the same change on another line of
# the function may be the very comparison that decides. Prints each fault.
faults_of() {
  local l before="" file at fn op here_op
  while IFS= read -r l; do
    case "$l" in '#'*|'') before="$l"; continue;; esac
    case "$before" in '# '*) ;; *) echo "no reason above: $l";; esac
    before="$l"
    [[ "$l" =~ ^(crates/[^:]+\.rs):([1-9][0-9]*):\ replace\ (.+)\ with\ .+\ in\ ([A-Za-z0-9_:]+)$ ]] || { echo "not a change on a line of a function: $l"; continue; }
    file="${BASH_REMATCH[1]}"; at="${BASH_REMATCH[2]}"; op="${BASH_REMATCH[3]}"; fn="${BASH_REMATCH[4]##*:}"
    here_op="$(sed -n "${at}p" "$here/../$file" 2>/dev/null | grep -oF -- " $op " | grep -c .)"
    [ "$here_op" = 1 ] || echo "line $at of $file holds '$op' $here_op times: $l"
    [ "$(sed -n "1,${at}p" "$here/../$file" 2>/dev/null | grep -oE '\bfn [a-z0-9_]+' | tail -1)" = "fn $fn" ] || echo "line $at of $file is not in $fn: $l"
  done < "$1"
}
list="$here/mutants-endless.txt"
if [ -f "$list" ]; then
  ok "there is a list"; n="$(grep -cvE '^(#|$)' "$list")"
  f="$(faults_of "$list")"; [ -z "$f" ] && ok "every entry names its line" || bad "$f"
  [ "$n" -gt 0 ] && ok "it names $n change(s)" || bad "it names nothing"
else bad "there is no scripts/mutants-endless.txt"; fi
m=crates/core/src/merkle.rs
loop="$(grep -nF 'while fnode & 1 == 0 && fnode != 0 {' "$here/../$m" | cut -d: -f1)"; verdict="$(grep -nF 'snode == 0 && &current == expected_root' "$here/../$m" | cut -d: -f1)"
one() { printf '# a reason\n%s\n' "$1" > "$t/one"; faults_of "$t/one"; }
[ -z "$(one "$m:$loop: replace && with || in verify_inclusion_at")" ] && ok "the loop on its line" || bad "the loop on its line is refused"
for x in "$m:$((loop + 1)): replace && with || in verify_inclusion_at" "$m:$loop: replace &&& with || in verify_inclusion_at" \
  "$m:$loop: replace && with || in verify_inclusion" "$m: replace && with || in verify_inclusion_at" "$m:99999: replace && with || in verify_inclusion_at"; do
  [ -n "$(one "$x")" ] && ok "refused in a list: $x" || bad "taken in a list: $x"
done
[ -n "$verdict" ] && ok "the same operator stands on line $verdict, where the answer is given" || bad "no second '&&' in verify_inclusion_at: this test needs another example"

# ---- scripts/mutants.sh: the stand-in writes the report of one crate from TIMEOUT and MISSED and ends with CODE
cat > "$t/bin/docker" <<'D'
#!/usr/bin/env bash
[ "$1" = run ] || exit 0
while [ $# -gt 0 ]; do [ "$1" != --output ] || out="$2"; shift; done
[ -z "${NO_REPORT:-}" ] || exit "$CODE"
m="$FAKE_ROOT/target/${out#/work/target/}/mutants.out"; mkdir -p "$m"
: > "$m/caught.txt"; : > "$m/unviable.txt"; echo '{}' > "$m/outcomes.json"
printf '%s' "${TIMEOUT:-}" > "$m/timeout.txt"; printf '%s' "${MISSED:-}" > "$m/missed.txt"
exit "$CODE"
D
chmod +x "$t/bin/docker"
run() { (cd "$t/root" && env HOME="$t/home" PATH="$t/bin:$PATH" FAKE_ROOT="$t/root" "$@" 2>&1); }
# expect CODE NAME TEXT command...
expect() {
  local want="$1" name="$2" text="$3" out code; shift 3
  out="$(run "$@")"; code=$?
  if [ "$code" = "$want" ] && [[ "$out" == *"$text"* ]]; then ok "$name"; else bad "$name: exit $code, wanted $want and '$text': $(tail -c 300 <<< "$out")"; fi
}
core="bash scripts/mutants.sh entropa-core"; kms="bash scripts/mutants.sh entropa-kms"
a="crates/core/src/x.rs:7:9: replace && with || in f"$'\n'; b="crates/core/src/x.rs:9:9: replace *= with /= in g"$'\n'
{ echo "# never ends"; echo "crates/core/src/x.rs:7: replace && with || in f"; echo "# nor this"; echo "crates/core/src/x.rs:9: replace *= with /= in g"; } > "$names"
expect 0 "exactly the named ones ran too long" "2 endless loop(s)" CODE=3 TIMEOUT="$a$b" $core
expect 0 "the same in another order" "2 endless loop(s)" CODE=3 TIMEOUT="$b$a" $core
expect 1 "one more ran too long" "ran too long and is not named: crates/core/src/x.rs:3: replace < with > in h" CODE=3 TIMEOUT="$a${b}crates/core/src/x.rs:3:1: replace < with > in h"$'\n' $core
expect 1 "a named one, twice" "ran too long and is not named: crates/core/src/x.rs:7: replace && with || in f" CODE=3 TIMEOUT="$a$a$b" $core
expect 1 "a named one did not run too long" "named as endless, and it did not run too long: crates/core/src/x.rs:9: replace *= with /= in g" CODE=3 TIMEOUT="$a" $core
expect 1 "the same change on another line ran too long, and the named one did not" "ran too long and is not named: crates/core/src/x.rs:17: replace && with || in f" CODE=3 TIMEOUT="crates/core/src/x.rs:17:9: replace && with || in f"$'\n'"$b" $core
expect 1 "none ran too long" "named as endless, and it did not run too long" CODE=0 $core
expect 1 "the named ones, and one was missed (code 3)" "missed" CODE=3 TIMEOUT="$a$b" MISSED="crates/core/src/x.rs:1:1: replace f with ()"$'\n' $core
expect 1 "the named ones, and one was missed (code 2)" "entropa-core ended with 2" CODE=2 TIMEOUT="$a$b" MISSED="crates/core/src/x.rs:1:1: replace f with ()"$'\n' $core
expect 1 "tests that fail without any change" "entropa-core ended with 4" CODE=4 TIMEOUT="$a$b" $core
expect 0 "another crate has none of them" "" CODE=0 $kms
expect 1 "another crate, one ran too long" "ran too long and is not named: crates/kms/src/y.rs:2: replace + with - in k" CODE=3 TIMEOUT="crates/kms/src/y.rs:2:2: replace + with - in k"$'\n' $kms
mv "$t/root/target" "$t/reports-1"
expect 1 "no report" "no report" CODE=0 NO_REPORT=1 $core
mv "$names" "$names.away"
expect 1 "no list" "no list" CODE=3 TIMEOUT="$a$b" $core
mv "$names.away" "$names"

# ---- the total of scripts/mutants-verdict.sh
r="$t/root/reports"; m="$r/verdict-0/mutants.out"; mkdir -p "$m"
echo "# none" > "$t/root/scripts/mutants-verdict-unviable.txt"
c="crates/core/src/x.rs:1:1: replace f with ()"
put() { printf '%s\n' "$c" > "$m/caught.txt"; printf '%s' "$1" > "$m/timeout.txt"; : > "$m/missed.txt"; : > "$m/unviable.txt"; echo '{}' > "$m/outcomes.json"; cat "$m"/{caught,timeout}.txt > "$r/verdict-list.txt"; }
total="bash scripts/mutants-verdict.sh total reports 1"
put "$a$b"; expect 0 "the total: exactly the named ones" "timeout: 2" $total
put "$a${b}crates/core/src/x.rs:3:1: replace < with > in h"$'\n'
expect 1 "the total: one more" "ran too long and is not named: crates/core/src/x.rs:3: replace < with > in h" $total
put "$a"; expect 1 "the total: a named one did not run too long" "named as endless, and it did not run too long: crates/core/src/x.rs:9: replace *= with /= in g" $total
put "crates/core/src/x.rs:17:9: replace && with || in f"$'\n'"$b"; expect 1 "the total: the same change on another line" "ran too long and is not named: crates/core/src/x.rs:17: replace && with || in f" $total
put "$a$b"; mv "$names" "$names.away"; expect 1 "the total: no list" "no list" $total
exit $fail
