#!/usr/bin/env bash
# The verdict mutation run (scripts/mutants-verdict.sh) with a stand-in for docker and cargo mutants: every listed change ends in
# exactly one report, and a change that was missed, ran too long, was never tested or was tested twice makes `total` fail. Nothing is
# built and no container is started.
# Usage: scripts/tests/mutants-verdict.sh
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
t="$(mktemp -d)"
mkdir -p "$t/root" "$t/bin" "$t/home"
cp -r "$here" "$t/root/scripts"
echo "# none" > "$t/root/scripts/mutants-endless.txt" # the changes below are made up (scripts/tests/mutants-endless.sh)
# docker: the image is present; `run` does what the run needs of cargo mutants: --list prints the changes, --shard k/n writes the
# report of every n-th change from the k-th. FAKE=missed|timeout|baseline makes a part end so.
cat > "$t/bin/docker" <<'D'
#!/usr/bin/env bash
[ "$1" = run ] || exit 0
printf '%s\n' "$*" >> "$FAKE_LOG"
shard=""; out=""; list=""; files=()
while [ $# -gt 0 ]; do
  case "$1" in --shard) shard="$2"; shift;; --output) out="$2"; shift;; --file) files+=("$2"); shift;; --list) list=1;; esac; shift
done
changes() { for f in "${files[@]}"; do [ "$f" = "${FAKE_EMPTY:-}" ] || for i in 1 2 3; do echo "$f:$i:1: replace a -> b with $i"; done; done; }
if [ -n "$list" ]; then echo "a line of the build, not a change"; changes; exit 0; fi
[ "${FAKE:-}" != baseline ] || exit 4
m="$FAKE_ROOT/target/${out#/work/target/}/mutants.out"; mkdir -p "$m"
for k in caught missed timeout unviable; do : > "$m/$k.txt"; done
changes | awk -v k="${shard%/*}" -v n="${shard#*/}" '(NR - 1) % n == k' > "$m/caught.txt"
echo '{}' > "$m/outcomes.json"
case "${FAKE:-}" in
  missed)  head -1 "$m/caught.txt" > "$m/missed.txt";  sed -i 1d "$m/caught.txt"; exit 2;;
  timeout) head -1 "$m/caught.txt" > "$m/timeout.txt"; sed -i 1d "$m/caught.txt"; exit 3;;
esac
D
chmod +x "$t/bin/docker"
run() { (cd "$t/root" && env HOME="$t/home" PATH="$t/bin:$PATH" FAKE_LOG="$t/log" FAKE_ROOT="$t/root" "$@" 2>&1); }
v="bash scripts/mutants-verdict.sh"
r="$t/root/target/mutants"
# expect CODE NAME TEXT command...
expect() {
  local want="$1" name="$2" text="$3" out code; shift 3
  out="$(run "$@")"; code=$?
  if [ "$code" = "$want" ] && [[ "$out" == *"$text"* ]]; then ok "$name"; else bad "$name: exit $code, wanted $want and '$text': $(tail -c 400 <<< "$out")"; fi
}

expect 0 "the list counts every change" "changes: 33" $v list
[ "$(grep -c . "$r/verdict-list.txt" 2>/dev/null)" = 33 ] && ok "only changes are in the list" || bad "the list holds something else"
expect 1 "a file without a change is named" "no change in crates/core/src/merkle.rs" FAKE_EMPTY=crates/core/src/merkle.rs $v list
expect 0 "the list again" "changes: 33" $v list
for f in $(sed 's/:.*//' "$r/verdict-list.txt" 2>/dev/null | sort -u); do
  [ -f "$here/../$f" ] || bad "the list names $f, which is not there"
done
for k in 0 1 2 3; do expect 0 "part $k" "part $k of 4 ended with 0" $v shard $k 4; done
log="$(cat "$t/log" 2>/dev/null)"
for w in "--test-package entropa-core,entropa-ledger,entropa-nodecore" "--sharding round-robin" "--shard 3/4" "-e ENTROPA_FAST_TESTS"; do
  case "$log" in *"$w"*) ok "the run is given $w";; *) bad "the run is not given $w";; esac
done
# a test that compares two times fails now and then on a busy machine, and a change would count as caught by it
slow=a1_the_last_appends_of_a_long_ledger_cost_no_more_than_twice_the_first
case "$log" in *" -- -- --skip $slow"*) ok "the test that compares times is left out";; *) bad "the test that compares times is not left out";; esac
grep -rq "fn $slow()" "$here/../crates/nodecore/tests" && ok "and it is still there under that name" || bad "no test $slow: was it renamed?"
expect 0 "every change caught, each in one report" "changes listed: 33, in the reports: 33" $v total target/mutants 4

mv "$r/verdict-2" "$r/away" 2>/dev/null
expect 1 "a part without a report" "part 2 has no report" $v total target/mutants 4
mv "$r/away" "$r/verdict-2" 2>/dev/null
c="$r/verdict-1/mutants.out/caught.txt"
cp "$c" "$t/caught" 2>/dev/null; first="$(head -1 "$t/caught" 2>/dev/null)"
sed -i 1d "$c" 2>/dev/null
expect 1 "a listed change in no report is named" "$first" $v total target/mutants 4
{ cat "$t/caught"; echo "$first"; } > "$c" 2>/dev/null
expect 1 "a change tested twice" "in a report twice, or not listed" $v total target/mutants 4
cp "$t/caught" "$c" 2>/dev/null

# a change that does not build tested nothing: only one that somebody looked at and named in the pin file is let through
pins="$t/root/scripts/mutants-verdict-unviable.txt"
name() { sed -E 's/^([^:]+):[0-9]+:[0-9]+: /\1: /' <<< "$1"; }
u="$r/verdict-1/mutants.out/unviable.txt"
grep -v '^#' "$here/mutants-verdict-unviable.txt" 2>/dev/null | grep -qvE '^crates/[^:]+\.rs: [^ ]' && bad "the pin file holds a line that is no change"
[ -f "$here/mutants-verdict-unviable.txt" ] && ok "there is a pin file" || bad "there is no pin file"
echo "# none" > "$pins"
echo "$first" > "$u"; sed -i 1d "$c"
expect 1 "a change that does not build and is not pinned" "does not build and is not pinned" $v total target/mutants 4
{ echo "# a reason"; name "$first"; } > "$pins"
expect 0 "the same change, pinned" "unviable: 1" $v total target/mutants 4
name "$first" >> "$pins"
expect 1 "pinned twice, there once" "pinned, and it builds now or is gone" $v total target/mutants 4
echo "crates/core/src/merkle.rs: replace nothing" > "$pins"
expect 1 "another one is pinned" "does not build and is not pinned" $v total target/mutants 4
cp "$t/caught" "$c"; : > "$u"; name "$first" > "$pins"
expect 1 "a pinned change that builds now" "pinned, and it builds now or is gone" $v total target/mutants 4
# a whole part, and every part, in which nothing was caught, however well it is pinned
cp "$t/caught" "$u"; : > "$c"; while read -r l; do name "$l"; done < "$t/caught" > "$pins"
expect 1 "a part with changes and none caught" "part 1 caught none of its" $v total target/mutants 4
cp "$t/caught" "$c"; : > "$u"; echo "# none" > "$pins"
mv "$pins" "$pins.away"
expect 1 "no pin file" "no pin file" $v total target/mutants 4
mv "$pins.away" "$pins"
# an empty line is no change, in the list and in a report
l="$r/verdict-list.txt"; cp "$l" "$t/list"; echo >> "$l"
expect 1 "a list with an empty line" "not a change" $v total target/mutants 4
echo >> "$c"
expect 1 "the same empty line in a report" "not a change" $v total target/mutants 4
cp "$t/list" "$l"
expect 1 "an empty line in a report only" "not a change" $v total target/mutants 4
cp "$t/caught" "$c"
# the totals are made on a machine where no container is built
mv "$t/root/scripts/lib-docker.sh" "$t/lib"
expect 0 "the totals need no container" "changes listed: 33, in the reports: 33" $v total target/mutants 4
mv "$t/lib" "$t/root/scripts/lib-docker.sh"

expect 0 "a part with a missed change is a result" "part 1 of 4 ended with 2" FAKE=missed $v shard 1 4
expect 1 "a missed change is named and fails the total" "missed: 1
$first" $v total target/mutants 4
expect 0 "a part with a change that ran too long is a result" "part 1 of 4 ended with 3" FAKE=timeout $v shard 1 4
expect 1 "a change that ran too long fails the total" "timeout: 1
$first" $v total target/mutants 4
expect 4 "tests that fail without any change are no result" "no result" FAKE=baseline $v shard 1 4
for a in "" "shard 4 4" "shard x 4" "shard 1" "total target/mutants" "list all"; do expect 64 "refused: '$a'" "Usage" $v $a; done

# the workflow hands out exactly the parts it totals
w="$here/../.github/workflows/mutants-verdict.yml"
parts="$(sed -n 's/^ *part: \[\(.*\)\]$/\1/p' "$w" 2>/dev/null | tr -d ' ' | tr ',' '\n')"
n="$(grep -c . <<< "$parts")"
if [ "$n" -gt 0 ] && [ "$parts" = "$(seq 0 $((n - 1)))" ] && grep -q "shard \${{ matrix.part }} $n\$" "$w" && grep -q "total reports $n\$" "$w"; then
  ok "the workflow's $n parts are 0 to $((n - 1)), and it totals $n"
else bad "the workflow's parts and its total do not agree"; fi
grep -qE '^      max-parallel: [1-6]( |$)' "$w" && ok "at most six machines at a time" || bad "the workflow takes more than six machines at a time"
exit $fail
