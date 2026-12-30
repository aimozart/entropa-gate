#!/usr/bin/env bash
# The steps of docs/RUNBOOK-FAILURES.md marked "drill", carried out on throwaway nodes, and a check that the runbook has a place for
# every verdict the program can give and every line the monitor can print. Builds entropa-gate, or takes the one DRILL_GATE
# names. This script removes nothing.
set -u
cd "$(dirname "$0")/../.."
. scripts/tests/lib-gate.sh; gate_under_test "${DRILL_GATE:-}"
export GATE
W=$(mktemp -d "${TMPDIR:-/tmp}/failure-drills.XXXXXX"); R=docs/RUNBOOK-FAILURES.md
fail=0; ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; fail=1; }
rec() { printf '{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"%s","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}' "$2" | "$GATE" record --dir "$1" >/dev/null 2>&1; }
says() { # $1 what, $2 node, $3 wanted verdict (its first word), rest: more arguments
  local what=$1 d=$2 v=$3 o; shift 3; o=$("$GATE" check --dir "$d" "$@" 2>/dev/null | sed -n 's/^verdict: \([a-z_]*\).*/\1/p')
  [ "$o" = "$v" ] && ok "$what: $v" || bad "$what: '$o', wanted $v"; }
A=(--anchor "$W/new.anchor" --require-anchor)

N="$W/node"; "$GATE" init --dir "$N" >/dev/null && rec "$N" a && rec "$N" b && sh scripts/node-backup.sh backup "$N" "$W/b.tar" > "$W/b.out" && rec "$N" c && "$GATE" anchor export --dir "$N" --out "$W/new.anchor" --signed >/dev/null || bad "setup"
sh scripts/node-backup.sh backup "$N" "$W/c.tar" > "$W/c.out" || bad "setup"
hash_of() { sed -n 's/^sha256: //p' "$1"; }

echo "== every alarm: a copy, and a look at the copy"
cp -pR "$N" "$W/copy" && says "a copy of the whole directory can be checked" "$W/copy" ok_anchored "${A[@]}"

echo "== after a crash the next record puts it right"
for f in records checkpoints; do
  d="$W/cut-$f"; cp -pR "$N" "$d"; printf '7265' >> "$d/ledger/$f.log"
  says "a cut line in $f.log" "$d" format_error "${A[@]}"
  rec "$d" next && says "after the next record" "$d" ok_anchored "${A[@]}" || bad "the next record was refused"
  ls "$d/ledger/" | grep -q "$f.log.partial-" && ok "what was cut is kept" || bad "what was cut is not kept"
done
d="$W/uncovered"; cp -pR "$N" "$d"; head -1 "$d/ledger/records.log" >> "$d/ledger/records.log"
says "a record without its checkpoint" "$d" checkpoint_mismatch "${A[@]}"
rec "$d" next && says "after the next record" "$d" ok_anchored "${A[@]}" || bad "the next record was refused"
ls "$d/ledger/" | grep -q 'uncovered-' && ok "the record is kept aside" || bad "the record is not kept aside"

echo "== more than one record without a checkpoint: nothing goes on by itself"
d="$W/lost"; cp -pR "$N" "$d"; mv "$d/ledger/checkpoints.log" "$W/lost-checkpoints"; cp -pR "$d" "$W/lost-before"
says "the checkpoints are gone" "$d" checkpoint_mismatch "${A[@]}"
m=$(printf '{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"x","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}' | "$GATE" record --dir "$d" 2>&1) && bad "the next record was taken" || ok "the next record is refused"
case "$m" in *"holds 3 records"*"covers 0"*"$R"*"More than one record without a checkpoint"*) ok "the message has both numbers and the place to read on" ;; *) bad "the message: $m" ;; esac
grep -q '^### More than one record without a checkpoint$' "$R" && ok "the runbook has that place" || bad "the runbook has no such place"
diff -r "$W/lost-before" "$d" >/dev/null && ok "nothing in the directory changed" || bad "the directory changed"
"$GATE" init --dir "$W/new-node" >/dev/null && rec "$W/new-node" first && says "a new node in a new directory records" "$W/new-node" ok_unanchored || bad "a new node could not record"
[ "$(C=1; tail -n +$((C + 1)) "$d/ledger/records.log" | LC_ALL=C awk '{ s = ""; for (i = 1; i < length($0); i += 2) { n = 16 * index(h, substr($0, i, 1)) + index(h, substr($0, i + 1, 1)) - 17; if (n > 31 && n != 127) s = s sprintf("%c", n) } print s }' h=0123456789abcdef - | grep -c '"ts":')" = 2 ] && ok "the records after a covered number can be read" || bad "the records could not be shown"

echo "== a last checkpoint this node did not sign: nothing goes on over it"
TITLE="A last checkpoint this node did not sign"
grep -q "^### $TITLE\$" "$R" && ok "the runbook has that place" || bad "the runbook has no such place"
DECISION='{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"x","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}'
says_no() { m=$(printf '%s' "$DECISION" | "$GATE" record --dir "$1" 2>&1) && bad "$2: the next record was taken" || ok "$2: the next record is refused"
  case "$m" in *"$3"*"$R"*"$TITLE"*) ok "$2: the message says which it is and where to read on" ;; *) bad "$2: the message: $m" ;; esac; }
d="$W/line"; cp -pR "$N" "$d"
# the last digit of the last signature is another one
awk 'NR==FNR { a[NR] = $0; n = NR; next } FNR == n { sub(/."}$/, (a[n] ~ /0"}$/) ? "1\"}" : "0\"}", a[n]); print a[n]; next } { print a[FNR] }' "$N/ledger/checkpoints.log" "$N/ledger/checkpoints.log" > "$W/c"
cat "$W/c" > "$d/ledger/checkpoints.log"; cp -pR "$d" "$W/line-before"
says_no "$d" "a changed signature" "its signature does not fit"
says "a changed signature" "$d" signature_invalid "${A[@]}"
diff -r "$W/line-before" "$d" >/dev/null && ok "nothing in the directory changed" || bad "the directory changed"
d="$W/key"; cp -pR "$N" "$d"; for f in "$W/new-node"/*.key; do cat "$f" > "$d/$(basename "$f")"; done
says_no "$d" "another key in the node" "it names another key"
for f in "$N"/*.key; do cat "$f" > "$d/$(basename "$f")"; done
rec "$d" next && ok "with its own key back it goes on" || bad "with its own key back it takes no record"

echo "== a change in the middle is not repaired by going on"
d="$W/changed"; cp -pR "$N" "$d"; { sed -n 2p "$N/ledger/records.log"; sed -n 1p "$N/ledger/records.log"; sed -n 3p "$N/ledger/records.log"; } > "$W/r"; cat "$W/r" > "$d/ledger/records.log"
says "two records changed places" "$d" checkpoint_mismatch "${A[@]}"
rec "$d" next && bad "a changed ledger takes another record" || ok "a changed ledger takes no more records"
says "and is still an alarm" "$d" checkpoint_mismatch "${A[@]}"

echo "== the newest backup that fits the newest anchor, into a new directory"
o=$(sh scripts/node-backup.sh restore "$W/b.tar" "$W/older" --sha256 "$(hash_of "$W/b.out")" --anchor "$W/new.anchor" 2>&1) && bad "an older backup was restored against a newer anchor" || ok "a backup older than the anchor is refused"
sh scripts/node-backup.sh restore "$W/c.tar" "$W/restored" --sha256 "$(hash_of "$W/c.out")" --anchor "$W/new.anchor" >/dev/null 2>&1 && says "the newest one" "$W/restored/node" ok_anchored "${A[@]}" || bad "the newest backup was refused"
rec "$W/restored/node" next && ok "and it records" || bad "the restored node cannot record"
sh scripts/node-backup.sh restore "$W/b.tar" "$W/older" --sha256 "$(hash_of "$W/b.out")" >/dev/null 2>&1; says "an old backup put back without the anchor is seen later" "$W/older/node" rolled_back "${A[@]}"

echo "== the runbook"
codes=$(sed -n '/pub fn code/,/^    }/p' crates/core/src/anchor.rs | grep -o '"[a-z_]*"' | tr -d '"' | grep -v '^ok_')
[ "$(wc -w <<<"$codes")" -ge 8 ] || bad "the verdicts could not be read from the source"
for c in $codes; do grep -q "\`$c\`" "$R" 2>/dev/null || bad "the runbook does not name the verdict $c"; done
lines=$(grep -oE 'say (alarm|warn) [a-z-]+' scripts/node-monitor.sh | sed 's/^say //' | sort -u)
[ "$(wc -l <<<"$lines")" -ge 10 ] || bad "the monitor's lines could not be read from the source"
while read -r l; do grep -q "^## .*\`$l\`" "$R" 2>/dev/null || bad "the runbook has no section for '$l'"; done <<<"$lines"
[ $fail = 0 ] && ok "a place for each of $(wc -w <<<"$codes") verdicts and $(wc -l <<<"$lines") lines"
echo "work directory: $W"
exit $fail
