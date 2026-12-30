#!/usr/bin/env bash
# scripts/node-monitor.sh on throwaway nodes: every fault it is there for is made on a copy, and must be named with the right
# exit code; it must never write to the node, and never say ok about something it could not look at. Builds entropa-gate, or
# takes the one MON_GATE names. This script removes nothing.
set -u
cd "$(dirname "$0")/../.."
. scripts/tests/lib-gate.sh; gate_under_test "${MON_GATE:-}"
W=$(mktemp -d "${TMPDIR:-/tmp}/node-monitor.XXXXXX")
M="$PWD/scripts/node-monitor.sh"
fail=0; ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; fail=1; }
rec() { printf '{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"%s","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}' "$2" | "$GATE" record --dir "$1" >/dev/null 2>&1; }
mon() { GATE="$GATE" sh "$M" "$@" 2>&1; }
tree() { (cd "$1" && find . -exec stat -c '%n %a %s %Y %i' {} + | LC_ALL=C sort; find . -type f -exec sha256sum {} + | LC_ALL=C sort); }
# $1 name, $2 wanted exit code, $3 a line the output must hold (a pattern), rest: the monitor's arguments
want() { local n=$1 c=$2 l=$3 o r; shift 3; o=$(mon "$@"); r=$?
  if [ $r = "$c" ] && grep -qE "$l" <<<"$o"; then ok "$n"; else bad "$n: exit $r, wanted $c and '$l': $(tr '\n' ';' <<<"$o" | cut -c1-300)"; fi; }
node() { cp -pR "$W/node" "$W/$1"; echo "$W/$1"; }

N="$W/node"; "$GATE" init --dir "$N" >/dev/null && rec "$N" a && "$GATE" anchor export --dir "$N" --out "$W/a.anchor" --signed >/dev/null && rec "$N" b && rec "$N" c || bad "setup"
# what a witness that signed the checkpoint over $1 records leaves in its state file, with that checkpoint's own root
signed() { printf '{"http://w.example":{"pubkey":"00",%s}}\n' "$(grep -oE '"root":"[0-9a-f]{64}","size":'"$1," "$N/ledger/checkpoints.log" | tr -d '\n' | sed 's/,$//')"; }
ANY="--disk-warn 100 --disk-alarm 100" # this machine's own disk is not under test

before=$(tree "$N")
# shellcheck disable=SC2086
{
want "1 a sound node with an anchor is ok" 0 '^ok +integrity .*anchored' "$N" --anchor "$W/a.anchor" $ANY
want "2 and the distance to the anchor is shown" 0 'behind=2' "$N" --anchor "$W/a.anchor" $ANY
want "3 without an anchor it says what is not seen" 1 '^warn +integrity .*no anchor' "$N" $ANY
want "4 an anchor too far behind is a warning" 1 '^warn +anchor ' "$N" --anchor "$W/a.anchor" --max-behind 1 $ANY
[ "$(tree "$N")" = "$before" ] && ok "5 the node is byte for byte and time for time as it was" || bad "5 the monitor changed the node"

d=$(node flipped); python3 -I -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]=ord("0") if b[len(b)//2]!=ord("0") else ord("1"); open(p,"wb").write(b)' "$d/ledger/records.log"
want "6 a changed record is an alarm" 2 '^alarm +integrity ' "$d" --anchor "$W/a.anchor" $ANY
d=$(node cut); for f in records checkpoints; do tail -n 1 "$d/ledger/$f.log" > "$d/one"; head -n 0 "$d/one" > "$d/ledger/$f.log"; done
want "7 an emptied ledger is an alarm when there is an anchor" 2 '^alarm +integrity ' "$d" --anchor "$W/a.anchor" $ANY
d=$(node nokey); mv "$d/platinum.key" "$W/key-aside"
want "8 a missing key is an alarm, not ok" 2 '^alarm +integrity ' "$d" --anchor "$W/a.anchor" $ANY
want "9 a node that is not there is an alarm" 2 '^alarm +node ' "$W/nowhere" $ANY
want "10 an anchor that is not there is an alarm" 2 '^alarm +integrity ' "$N" --anchor "$W/no.anchor" $ANY
d=$(node aside); echo x > "$d/ledger/records.log.uncovered-1"
want "11 bytes set aside after a crash are a warning" 1 '^warn +set-aside .*1 ' "$d" --anchor "$W/a.anchor" $ANY
want "12 a full disk is an alarm" 2 '^alarm +disk ' "$N" --anchor "$W/a.anchor" --disk-warn 0 --disk-alarm 0
want "13 a filling disk is a warning" 1 '^warn +disk ' "$N" --anchor "$W/a.anchor" --disk-warn 0 --disk-alarm 100
d=$(node quiet); touch -d '2 hours ago' "$d/ledger/records.log"
want "14 a node gone quiet is a warning, when asked" 1 '^warn +quiet ' "$d" --anchor "$W/a.anchor" --max-quiet 3600 $ANY
want "15 and not when it is within the time" 0 '^ok +quiet ' "$N" --anchor "$W/a.anchor" --max-quiet 3600 $ANY
d=$(node lag); signed 1 > "$d/ledger/witness-state.json"
want "16 a witness that is behind is a warning" 1 '^warn +witness .*behind=2' "$d" --anchor "$W/a.anchor" $ANY
d=$(node level); signed 3 > "$d/ledger/witness-state.json"
want "17 a witness that is level is ok" 0 '^ok +witness ' "$d" --anchor "$W/a.anchor" $ANY
d=$(node badstate); echo 'not json' > "$d/ledger/witness-state.json"
want "18 a witness state that cannot be read is an alarm" 2 '^alarm +witness ' "$d" --anchor "$W/a.anchor" $ANY
}
# a node that records work, with or without decisions: each ledger that is there gets its own line
d=$(node worker); mkdir "$d/work"; cp "$d/ledger/records.log" "$d/ledger/checkpoints.log" "$d/work/"; touch -d '2 hours ago' "$d/work/records.log"
quiet() { # $1 name, $2 how often, $3 pattern
  o=$(GATE="$GATE" sh "$M" "$d" --anchor "$W/a.anchor" --max-quiet 3600 $ANY 2>&1); n=$(grep -cE "$3" <<<"$o"); [ "$n" = "$2" ] && ok "$1" || bad "$1: $(grep ' quiet ' <<<"$o" | tr '\n' ';')"; }
quiet "31 a work ledger gone quiet is a warning of its own" 1 '^warn +quiet work: '
quiet "32 beside decisions that are recorded" 1 '^ok +quiet ledger: '
mv "$d/ledger" "$W/ledger-aside"; mkdir "$d/ledger"
quiet "33 a node that records only work is no alarm" 0 '^alarm +quiet |quiet ledger: '
quiet "34 and its silence is seen" 1 '^warn +quiet work: '
d=$(node nothing); mv "$d/ledger" "$W/ledger-aside-2"; mkdir "$d/ledger"
quiet "35 no record file in either is an alarm" 1 '^alarm +quiet '
d=$(node lag2); signed 1 > "$d/ledger/witness-state.json"
want "36 a witness behind by no more than allowed is ok, and still says so" 0 '^ok +witness .*behind=2' "$d" --anchor "$W/a.anchor" --max-unwitnessed 2 $ANY
want "37 one more is a warning" 1 '^warn +witness .*behind=2' "$d" --anchor "$W/a.anchor" --max-unwitnessed 1 $ANY
# the work ledger against a size and root that were kept elsewhere; the stand-in notes what it was asked
d=$(node seen); mkdir "$d/work"; H=$(printf 'ab%.0s' $(seq 32))
printf '#!/bin/sh\n[ "$1" != work ] || { [ "$2" != verify ] || echo "$*" >> "%s/asked"; [ "$2" != verify ] || echo "OK records=5 checkpoints=5 root=00"; [ "$2" != status ] || echo "pending=0 stuck=0"; exit 0; }\nexec "%s" "$@"\n' "$W" "$GATE" > "$W/notes"; chmod 755 "$W/notes"
o=$(GATE="$W/notes" sh "$M" "$d" --anchor "$W/a.anchor" --work-seen "3:$H" $ANY 2>&1); r=$?
[ $r = 0 ] && grep -q -- "--size 3 --root $H" "$W/asked" && grep -qE '^ok +work .*behind=2' <<<"$o" && ok "38 the work ledger is held against what was kept elsewhere" || bad "38 --work-seen: exit $r: $(grep ' work ' <<<"$o")"
o=$(GATE="$W/notes" sh "$M" "$d" --anchor "$W/a.anchor" $ANY 2>&1); grep -qE '^ok +work .*nothing kept elsewhere' <<<"$o" && ok "39 without it the line says so" || bad "39 without --work-seen: $(grep ' work ' <<<"$o")"
# what the line shows can be noted and given back as it is, in both forms of the line
sed "s/root=00/root=$H/" "$W/notes" > "$W/rooted"; chmod 755 "$W/rooted"
for kept in "" "--work-seen 3:$H"; do
  # shellcheck disable=SC2086
  o=$(GATE="$W/rooted" sh "$M" "$d" --anchor "$W/a.anchor" $kept $ANY 2>&1); back=$(sed -n 's/^ok  *work records=\([0-9]*\) root=\([0-9a-f]\{64\}\)[; ].*/\1:\2/p' <<<"$o")
  [ "$back" = "5:$H" ] && GATE="$W/rooted" sh "$M" "$d" --anchor "$W/a.anchor" --work-seen "$back" $ANY 2>&1 | grep -qE '^ok +work .*behind=0' && ok "39b the size and root to keep are in the line (${kept:-nothing kept})" || bad "39b (${kept:-nothing kept}): $(grep ' work ' <<<"$o")"
done
# the size and the root to keep are of ONE line, the first that begins with OK: a remark with a number of its own is not part of it
sed 's/echo "OK records=5/echo "note: records=7 are no part of the answer" >\&2; echo "OK records=5/' "$W/rooted" > "$W/remark"; chmod 755 "$W/remark"
o=$(GATE="$W/remark" sh "$M" "$d" --anchor "$W/a.anchor" $ANY 2>&1); grep -qE "^ok +work records=5 root=$H;" <<<"$o" && ok "39c the size and the root are of one line" || bad "39c $(grep ' work ' <<<"$o")"
# a node that never decides, said by the operator: only then are 0 decisions ok
"$GATE" init --dir "$W/none" >/dev/null || bad "setup"
want "40 no decisions, as the operator said, is ok" 0 '^ok +integrity .*no decisions, as you said' "$W/none" --no-decisions $ANY
want "41 without the word the warning stays" 1 '^warn +integrity ' "$W/none" $ANY
want "42 decisions where there should be none are a warning that says so" 1 '^warn +integrity .*records=3.*no-decisions' "$N" --no-decisions $ANY
want "43 also beside an anchor, before other options" 1 '^warn +integrity .*no-decisions' "$N" --no-decisions --anchor "$W/a.anchor" $ANY
d=$(node flipped2); printf '7265' >> "$d/ledger/records.log"
want "44 and a fault is still an alarm" 2 '^alarm +integrity ' "$d" --no-decisions $ANY
# a witness that signed more than the ledger holds, or another root, is the sign that the ledger was put back or written again
two() { printf '{"http://a.example":{"pubkey":"00","root":"%s","size":%s},"http://b.example":{"pubkey":"00","root":"%s","size":%s}}\n' "$@"; }
root() { grep -oE '"root":"[0-9a-f]{64}","size":'"$1," "$N/ledger/checkpoints.log" | cut -d'"' -f4; }
OTHER=$(printf '77%.0s' $(seq 32)); R1=$(root 1); R3=$(root 3)
state() { # $1 name, $2 exit code, $3 pattern, $4 the witness state, rest: options
  local n=$1 c=$2 l=$3 t=$4; shift 4; d=$(node "state-${n%% *}"); printf '%s\n' "$t" > "$d/ledger/witness-state.json"
  want "$n" "$c" "$l" "$d" --anchor "$W/a.anchor" $ANY "$@"; }
state "45 a witness ahead of the ledger is an alarm" 2 '^alarm +witness ledger: the ledger went back.* 5 .* 3' "$(two "$OTHER" 5 "$OTHER" 5)"
state "46 also when another witness is level" 2 '^alarm +witness ledger: the ledger went back' "$(two "$R3" 3 "$OTHER" 5)"
state "47 also when another one is behind, however far behind is allowed" 2 '^alarm +witness ledger: the ledger went back' "$(two "$R1" 1 "$OTHER" 4)" --max-unwitnessed 100
state "48 another root at the same size is an alarm" 2 '^alarm +witness ledger: .*another root.* 3' "$(two "$R3" 3 "$OTHER" 3)"
state "49 and at an older size" 2 '^alarm +witness ledger: .*another root.* 1' "$(two "$OTHER" 1 "$R3" 3)" --max-unwitnessed 100
state "50 the right roots are ok" 0 '^ok +witness ledger: behind=2' "$(two "$R1" 1 "$R3" 3)" --max-unwitnessed 2
state "51 a size no ledger has cannot be read" 2 '^alarm +witness ledger: .*cannot be read' "$(two "$R3" 3 "$OTHER" 99999999999999999999999)"
state "52 nor can an entry of another form beside a right one" 2 '^alarm +witness ledger: .*cannot be read' '{"http://a.example":{"pubkey":"00","root":"'"$R3"'","size":3},"http://b.example":{"pubkey":"00","size":"3"}}'
state "53 a witness state without a root is a warning" 1 '^warn +witness ledger: .*without a root' '{"http://a.example":{"pubkey":"00","size":3}}'
state "60 also beside a right one" 1 '^warn +witness ledger: .*without a root' '{"http://a.example":{"pubkey":"00","root":"'"$R3"'","size":3},"http://b.example":{"pubkey":"00","size":3}}'
state "61 but another root is the louder one" 2 '^alarm +witness ledger: .*another root' '{"http://a.example":{"pubkey":"00","root":"'"$OTHER"'","size":3},"http://b.example":{"pubkey":"00","size":3}}'
right='"http://a.example":{"pubkey":"00","root":"'"$R3"'","size":3}'
for e in '"http://b.example":{"root":"'"$R3"'","size":3}' '"http://b.example":{"size":3}' '"http://b.example":{}' '"http://b.example":5' '"http://b.example":{"pubkey":"00","root":"'"$R3"'","size":3,"x":1}' '"x"'; do
  state "62 nor can $(cut -c1-60 <<<"$e") beside a right one" 2 '^alarm +witness ledger: .*cannot be read' "{$right,$e}"; state "63 nor before it" 2 '^alarm +witness ledger: .*cannot be read' "{$e,$right}"
done
state "64 nor what follows the end" 2 '^alarm +witness ledger: .*cannot be read' "{$right}{}"
state "66 nor a second line" 2 '^alarm +witness ledger: .*cannot be read' "{$right}
\"http://b.example\""
state "65 an address with a quote in it is read" 0 '^ok +witness ledger: level at 3' "{\"http://a.example/\\\"x\\\":{\":{\"pubkey\":\"00\",\"root\":\"$R3\",\"size\":3}}"
d=$(node gap); two "$R1" 1 "$(root 2)" 2 > "$d/ledger/witness-state.json"; sed -i 2d "$d/ledger/checkpoints.log"
want "54 a checkpoint that a witness signed and the ledger no longer has is named" 2 '^warn +witness ledger: .*no checkpoint.* 2' "$d" --anchor "$W/a.anchor" --max-unwitnessed 9 $ANY
d=$(node half); signed 3 > "$d/ledger/witness-state.json"; printf '{"counter":4,"prev":"00","root":"%s","size":1' "$OTHER" >> "$d/ledger/checkpoints.log"
want "55 a checkpoint that is still being written is not read" 2 '^ok +witness ledger: level at 3' "$d" --anchor "$W/a.anchor" $ANY
# a writer and a witness at work while the monitor looks, with every tool it reads with made slow: never a false alarm
d=$(node live); mkdir "$W/slow"; for t in grep tail sed cat awk; do printf '#!/bin/sh\n"%s" "$@"; r=$?; sleep 0.05; exit $r\n' "$(command -v $t)" > "$W/slow/$t"; done; chmod 755 "$W/slow"/*
: > "$W/go"
( while [ -e "$W/go" ] && [ "$(wc -l < "$d/ledger/records.log")" -lt 2000 ]; do rec "$d" live
    printf '{"http://w.example":{"pubkey":"00",%s}}\n' "$(tail -n 1 "$d/ledger/checkpoints.log" | grep -oE '"root":"[0-9a-f]{64}","size":[0-9]+')" > "$W/state.new"; cp "$W/state.new" "$d/ledger/witness-state.new"; mv "$d/ledger/witness-state.new" "$d/ledger/witness-state.json"; done ) & writer=$!
while [ ! -e "$d/ledger/witness-state.json" ]; do sleep 0.05; done
o=""; for _ in 1 2 3 4 5 6 7 8; do o="$o$(PATH="$W/slow:$PATH" GATE=false sh "$M" "$d" $ANY 2>&1 | grep ' witness ')
"; done; mv "$W/go" "$W/stop"; wait "$writer"
[ "$(grep -cE '^(ok|warn) +witness ledger: ' <<<"$o")" = 8 ] && ok "56 a live writer and a live witness are no false alarm" || bad "56 a live writer and witness: $(sort <<<"$o" | uniq -c | tr '\n' ';')"
for l in evidence-ledger council-ledger approvals; do
  d=$(node "aside-$l"); mkdir "$d/$l"; echo x > "$d/$l/records.log.uncovered-1"
  want "57 bytes set aside in $l are a warning" 1 '^warn +set-aside .*1 ' "$d" --anchor "$W/a.anchor" $ANY
done
d=$(node future); touch -d '2 days' "$d/ledger/records.log"
want "58 a record file dated in the future is a warning" 1 '^warn +quiet ledger: .*future' "$d" --anchor "$W/a.anchor" --max-quiet 60 $ANY
# the real program: a queue it cannot look into is never called empty
queue() { want "59 $1 is an alarm" 2 '^alarm +queue .*cannot be read' "$d" --anchor "$W/a.anchor" $ANY; }
d=$(node q-closed); mkdir -m 700 "$d/outbox"; echo '{}' > "$d/outbox/00000001.json"; chmod 000 "$d/outbox"; queue "a queue that cannot be opened"; chmod 700 "$d/outbox"
d=$(node q-file); echo x > "$d/outbox"; queue "a queue that is a file"
d=$(node q-below); mkdir -m 700 "$d/outbox" "$d/outbox/new"; echo '{}' > "$d/outbox/new/00000001.json"; queue "a folder in the queue"
d=$(node q-name); mkdir -m 700 "$d/outbox"; echo '{}' > "$d/outbox/00000001.JSON"; queue "a file in the queue that no replay reads"
d=$(node q-unfinished); mkdir -m 700 "$d/outbox"; echo '{}' > "$d/outbox/.writing-1-0-1"
want "67 an entry still being written is no news" 0 '^ok +queue ' "$d" --anchor "$W/a.anchor" $ANY
touch -d '2 hours ago' "$d/outbox/.writing-1-0-1"
want "68 an entry a stopped command left unfinished is a warning" 1 '^warn +queue .*unfinished=1' "$d" --anchor "$W/a.anchor" $ANY
for k in decisions evidence council; do
  d=$(node "own-$k"); mv "$d/platinum.key" "$d/$k.key"
  want "69 a node with $k.key and no platinum.key is an alarm that says whose it is" 2 '^alarm +integrity .*entropa-platinum.*does not read' "$d" --anchor "$W/a.anchor" $ANY
done
# a program that hangs, and one that is missing
printf '#!/bin/sh\nsleep 60\n' > "$W/hangs"; chmod 755 "$W/hangs"
o=$(GATE="$W/hangs" sh "$M" "$N" --anchor "$W/a.anchor" --time-limit 1 --disk-warn 100 --disk-alarm 100 2>&1); r=$?
[ $r = 2 ] && grep -qE '^alarm +integrity .*time limit' <<<"$o" && ok "19 a check that hangs is an alarm" || bad "19 a check that hangs: exit $r: $o"
o=$(GATE="$W/missing" sh "$M" "$N" --anchor "$W/a.anchor" 2>&1); r=$?
[ $r = 2 ] && grep -qE '^alarm +integrity ' <<<"$o" && ok "20 a missing program is an alarm" || bad "20 a missing program: exit $r: $o"
# the work ledger and its queue: a stand-in answers the 'work' calls, the real program all others
printf '#!/bin/sh\nif [ "$1" = work ]; then cat "%s/say-$2"; exit "$(cat "%s/rc-$2")"; fi\nexec "%s" "$@"\n' "$W" "$W" "$GATE" > "$W/withwork"; chmod 755 "$W/withwork"
d=$(node work); mkdir "$d/work"
work() { # $1 name, $2 wanted exit, $3 pattern, $4/$5 answer and code of verify, $6/$7 of status
  echo "$4" > "$W/say-verify"; echo "$5" > "$W/rc-verify"; echo "$6" > "$W/say-status"; echo "$7" > "$W/rc-status"
  o=$(GATE="$W/withwork" sh "$M" "$d" --anchor "$W/a.anchor" --disk-warn 100 --disk-alarm 100 2>&1); r=$?
  [ $r = "$2" ] && grep -qE "$3" <<<"$o" && ok "$1" || bad "$1: exit $r: $(tr '\n' ';' <<<"$o" | cut -c1-300)"; }
V='OK records=5 checkpoints=5 root=00'
work "23 a sound work ledger is ok" 0 '^ok +work .*records=5' "$V" 0 'pending=0 stuck=0' 0
work "24 a work ledger that does not verify is an alarm" 2 '^alarm +work ' 'io: refused' 1 'pending=0 stuck=0' 0
work "25 waiting events are a warning" 1 '^warn +queue .*pending=3' "$V" 0 'pending=3 stuck=0' 0
work "26 stuck events are an alarm" 2 '^alarm +queue .*stuck=1' "$V" 0 'pending=0 stuck=1' 0
work "27 a queue that cannot be read is an alarm" 2 '^alarm +queue ' "$V" 0 'something else' 0
work "28 and so is a status that fails" 2 '^alarm +queue ' "$V" 0 'pending=0 stuck=0' 1
# the real program: an entry that can never be recorded, in a node that has no work ledger yet
d=$(node junk); mkdir -m 700 "$d/outbox"; echo junk > "$d/outbox/0001.json"; chmod 600 "$d/outbox/0001.json"
want "29 an event that waits before there is a work ledger is seen" 1 '^warn +queue .*pending=1' "$d" --anchor "$W/a.anchor" $ANY
"$GATE" work replay --dir "$d" >/dev/null 2>&1
want "30 and a stuck one is an alarm that says stuck" 2 '^alarm +queue .*stuck=1' "$d" --anchor "$W/a.anchor" $ANY
for a in "--anchr x" "--max-behind two" "--disk-warn 101" "--max-unwitnessed -1" "--work-seen 3" "--work-seen 3:xyz" "--work-seen :" "--time-limit 0" "--time-limit 000" "--anchor"; do
  # shellcheck disable=SC2086
  o=$(mon "$N" $a); r=$?; [ $r = 3 ] && ok "21 wrong use ends with 3 ($a)" || bad "21 wrong use ($a): exit $r"
done
o=$(mon "$N" --anchor "$W/a.anchor"); grep -qvE '^(ok|warn|alarm) +[a-z-]+ .' <<<"$o" && bad "22 a line has another form: $o" || { [ -n "$o" ] && ok "22 every line is 'state name words'" || bad "22 no output"; }
echo "work directory: $W"
exit $fail
