#!/bin/sh
# Looks at one node directory once and says what it sees. It reads only: it writes nothing, sends nothing and repairs nothing.
#   sh node-monitor.sh NODE_DIR [--anchor FILE]... [--max-behind RECORDS] [--max-quiet SECONDS]
#                      [--work-seen RECORDS:ROOT] [--max-unwitnessed RECORDS] [--no-decisions]
#                      [--disk-warn PERCENT] [--disk-alarm PERCENT] [--time-limit SECONDS]
# One line for each thing: 'ok', 'warn' or 'alarm', a name, and words. Exit code: 0 all ok, 1 a warning, 2 an alarm, 3 wrong use.
# What could not be looked at is an alarm, never ok. Run it from your own scheduler and act on the exit code (what to do:
# docs/RUNBOOK-FAILURES.md). Give it an anchor that was kept on another machine: without one a ledger rewritten by whoever holds
# the key looks sound. The same for a work ledger: RECORDS:ROOT are the records= and root= that the line 'work' (or
# 'entropa-gate work verify') showed at an earlier time, noted on another machine. --no-decisions says that this node never records a decision, so 0 of them is ok. It needs to run as the user of the node, because the check reads the node's key file.
# VERIFIED here are the decision ledger (ledger) and the work ledger (work) only. evidence-ledger, council-ledger and approvals are NOT:
# of these it sees files that were set aside, and in the first two whether what a witness signed fits the checkpoints as they stand there.
# For nodes of entropa-gate, and of entropa-platinum with the one shared key (platinum.key). One with a key for each ledger
# (decisions.key and others) it cannot check: entropa-gate does not read those keys, and the integrity line is an alarm that says so.
# GATE names the entropa-gate program (default: entropa-gate on PATH).
set -u
GATE=${GATE:-entropa-gate}
usage() { sed -n '3,6p' "$0" >&2; exit 3; }
whole() { case "$1" in ''|*[!0-9]*) usage ;; esac; [ "${#1}" -le 9 ] || usage; }
percent() { whole "$1"; [ "$1" -le 100 ] || usage; }
[ $# -ge 1 ] || usage
dir=$1; shift
case "$dir" in -*) usage ;; esac
anchors=0; behind_max=""; quiet_max=""; work_seen=""; unwitnessed_max=0; disk_warn=70; disk_alarm=85; limit=600
n=$#
none=""
while [ "$n" -gt 0 ]; do
  if [ "$1" = --no-decisions ]; then none=1; shift; n=$((n - 1)); continue; fi
  [ "$n" -ge 2 ] || usage
  o=$1; v=$2; shift 2; n=$((n - 2))
  case "$o" in
    --anchor) set -- "$@" --anchor "$v"; anchors=$((anchors + 1)) ;; # what is left in "$@" at the end is the anchors
    --max-behind) whole "$v"; behind_max=$v ;;
    --max-quiet) whole "$v"; quiet_max=$v ;;
    --max-unwitnessed) whole "$v"; unwitnessed_max=$v ;;
    --work-seen) case "$v" in *:*) ;; *) usage ;; esac; whole "${v%%:*}"; case "${v#*:}" in *[!0-9a-f]*) usage ;; esac
      r=${v#*:}; [ "${#r}" = 64 ] || usage; work_seen=$v ;;
    --disk-warn) percent "$v"; disk_warn=$v ;;
    --disk-alarm) percent "$v"; disk_alarm=$v ;;
    --time-limit) whole "$v"; [ "$v" -gt 0 ] || usage; limit=$v ;; # 0 would be no limit
    *) usage ;;
  esac
done
worst=0
say() { # $1 state, $2 name, rest: words, on one line and without control characters
  s=$1; name=$2; shift 2
  printf '%-5s %s %s\n' "$s" "$name" "$(printf '%s' "$*" | tr '\n' ' ' | tr -d '\000-\037\177' | cut -c1-300)"
  case "$s" in alarm) worst=2 ;; warn) [ "$worst" = 2 ] || worst=1 ;; esac
}
field() { printf '%s\n' "$2" | sed -n "s/^\(.* \)\{0,1\}$1=\([0-9][0-9]*\)\( .*\)\{0,1\}\$/\2/p" | head -1; }

[ -d "$dir" ] && [ -r "$dir" ] && [ -x "$dir" ] || { say alarm node "the node directory is not there or cannot be read"; exit 2; }

# the ledger: signatures, hash tree, and the anchors
start=$(date +%s); must=""; [ "$anchors" = 0 ] || must=--require-anchor
# shellcheck disable=SC2086
out=$(timeout "$limit" "$GATE" check --dir "$dir" "$@" $must 2>&1 < /dev/null); rc=$?
took=$(($(date +%s) - start)); verdict=$(printf '%s\n' "$out" | sed -n 's/^verdict: //p' | head -1); records=$(field records "$out")
if [ $rc = 124 ]; then say alarm integrity "the check did not end within the time limit of $limit s"
elif [ $rc != 0 ] || [ -z "$records" ]; then say alarm integrity "exit $rc: ${verdict:-$(printf '%s\n' "$out" | tail -1)}"
elif [ -n "$none" ] && [ "$records" = 0 ] && [ "$anchors" = 0 ]; then say ok integrity "$verdict records=0 seconds=$took: no decisions, as you said"
elif [ -n "$none" ]; then say warn integrity "$verdict records=$records seconds=$took: there are decisions, although --no-decisions was given"
elif [ "$anchors" = 0 ]; then say warn integrity "$verdict records=$records seconds=$took; no anchor was given, so a rewritten ledger would look the same"
else
  say ok integrity "$verdict records=$records seconds=$took"
  at=0; for a in "$@"; do [ "$a" = --anchor ] && continue; s=$(grep -o '"size":[0-9]*' "$a" 2>/dev/null | head -1 | tr -dc 0-9); [ "${s:-0}" -le "$at" ] || at=$s; done
  behind=$((records - at))
  if [ -n "$behind_max" ] && [ "$behind" -gt "$behind_max" ]; then say warn anchor "behind=$behind records, more than $behind_max: export a new one and keep it on another machine"
  else say ok anchor "behind=$behind records"; fi
fi

# what a writer set aside after a crash or a full disk: nothing is lost by it, but somebody should know
aside=0
for l in ledger work evidence-ledger council-ledger approvals; do
  for f in "$dir/$l"/*.partial-* "$dir/$l"/*.uncovered-*; do [ ! -e "$f" ] || aside=$((aside + 1)); done
done
if [ "$aside" = 0 ]; then say ok set-aside "0 files"; else say warn set-aside "$aside file(s) were set aside after a crash or a full disk"; fi

# the work ledger and the events that wait for it
if [ -e "$dir/work" ]; then
  set --; [ -z "$work_seen" ] || set -- --size "${work_seen%%:*}" --root "${work_seen#*:}"
  out=$(timeout "$limit" "$GATE" work verify --dir "$dir" "$@" 2>&1 < /dev/null); rc=$?
  # what is said of the ledger is of one line, the first that begins with OK
  line=$(printf '%s\n' "$out" | grep '^OK ' | head -1); n=$(field records "$line")
  # the size and root to note on another machine for --work-seen
  now="records=$n$(printf '%s\n' "$line" | sed -n 's/^OK .* root=\([0-9a-f]\{64\}\)\( .*\)\{0,1\}$/ root=\1/p')"
  if [ $rc = 124 ]; then say alarm work "the check did not end within the time limit of $limit s"
  elif [ $rc != 0 ] || [ -z "$n" ]; then say alarm work "exit $rc: $(printf '%s\n' "$out" | tail -1)"
  elif [ -z "$work_seen" ]; then say ok work "$now; compared with nothing kept elsewhere"
  else say ok work "$now behind=$((n - ${work_seen%%:*})) records"; fi
fi
if [ -e "$dir/work" ] || [ -e "$dir/outbox" ]; then
  out=$(timeout "$limit" "$GATE" work status --dir "$dir" 2>&1 < /dev/null); rc=$?; p=$(field pending "$out"); s=$(field stuck "$out")
  u=$(printf '%s\n' "$out" | sed -n 's/^unfinished \([0-9][0-9]*\)$/\1/p')
  # 'work status' itself ends with 1 when an event is stuck
  if [ -z "$p" ] || [ -z "$s" ]; then say alarm queue "exit $rc: the queue cannot be read"
  elif [ "$s" -gt 0 ]; then say alarm queue "pending=$p stuck=$s: stuck events are not recorded"
  elif [ $rc != 0 ]; then say alarm queue "exit $rc: the queue cannot be read"
  elif [ "$p" -gt 0 ]; then say warn queue "pending=$p stuck=0: the next 'work record' or 'work replay' records them"
  elif [ -n "$u" ]; then say warn queue "pending=0 stuck=0 unfinished=$u: a stopped command left half an entry in the outbox"
  else say ok queue "pending=0 stuck=0"; fi
fi

# What each witness signed, against the ledger. The state is read BEFORE the checkpoints: a writer and a witness that go on meanwhile
# can then only make the ledger longer than what was signed, never shorter.
# A number still being written is not read: the comma after it is not there yet.
num='(0|[1-9][0-9]{0,17})'
name='"([^"\\]|\\.)*"'; entry='\{"pubkey":"[^"]*",("root":"[0-9a-f]{64}",)?"size":'"$num"'\}'
for l in ledger work evidence-ledger council-ledger; do
  f="$dir/$l/witness-state.json"; [ -e "$f" ] || continue
  state=$(cat "$f" 2>/dev/null)
  # one 'size root' for each witness ('-' when no root was kept), and only when the whole file has the form the program writes
  kept=""
  if [ "$(printf '%s\n' "$state" | wc -l)" -eq 1 ] && printf '%s\n' "$state" | grep -qxE "\{$name:$entry(,$name:$entry)*\}"; then
    kept=$(printf '%s\n' "$state" | grep -oE "$entry" | sed 's/.*"size":\([0-9]*\)}$/\1 &/; s/ .*"root":"\([0-9a-f]*\)".*/ \1/; s/ {.*/ -/' | sort -n)
  fi
  # one 'size root' for each checkpoint
  cps=$(grep -oE '"root":"[0-9a-f]{64}","size":'"$num," "$dir/$l/checkpoints.log" 2>/dev/null | sed 's/"root":"\([0-9a-f]*\)","size":\([0-9]*\),/\2 \1/')
  size=$(printf '%s\n' "$cps" | tail -n 1 | cut -d' ' -f1)
  if [ -z "$size" ] || [ -z "$kept" ]; then
    say alarm witness "$l: the witness state or the newest checkpoint cannot be read"; continue
  fi
  least=$(printf '%s\n' "$kept" | head -n 1 | cut -d' ' -f1); most=$(printf '%s\n' "$kept" | tail -n 1 | cut -d' ' -f1)
  if [ "$most" -gt "$size" ]; then
    say alarm witness "$l: the ledger went back: a witness signed $most records and the newest checkpoint covers $size"; continue
  fi
  other=""; gone=""; bare=""
  while read -r n r; do
    [ "$r" != - ] || { bare=1; continue; }
    if printf '%s\n' "$cps" | grep -qx "$n $r"; then :
    elif printf '%s\n' "$cps" | grep -q "^$n "; then other=$n
    else gone=$n; fi
  done <<EOF
$kept
EOF
  if [ -n "$other" ]; then say alarm witness "$l: a witness signed another root for $other records than the ledger's checkpoint has: not the same ledger"
  elif [ -n "$gone" ]; then say warn witness "$l: the ledger has no checkpoint over $gone records, and a witness signed one"
  elif [ -n "$bare" ]; then say warn witness "$l: a witness is kept without a root, so only its size could be compared"
  elif [ $((size - least)) -gt "$unwitnessed_max" ]; then say warn witness "$l: behind=$((size - least)) records at the slowest witness"
  elif [ "$least" -lt "$size" ]; then say ok witness "$l: behind=$((size - least)) records at the slowest witness"
  else say ok witness "$l: level at $size"; fi
done

used=$(df -P "$dir" 2>/dev/null | tail -n 1 | sed -n 's/.* \([0-9][0-9]*\)% .*/\1/p')
if [ -z "$used" ]; then say alarm disk "the disk cannot be read"
elif [ "$used" -ge "$disk_alarm" ]; then say alarm disk "$used% used"
elif [ "$used" -ge "$disk_warn" ]; then say warn disk "$used% used"
else say ok disk "$used% used"; fi

if [ -n "$quiet_max" ]; then
  some=""
  for l in ledger work; do
    last=$(stat -c %Y "$dir/$l/records.log" 2>/dev/null); [ -n "$last" ] || continue
    some=1; idle=$(($(date +%s) - last))
    if [ "$idle" -lt 0 ]; then say warn quiet "$l: the record file is dated $((-idle)) s in the future, so its silence cannot be told"
    elif [ "$idle" -gt "$quiet_max" ]; then say warn quiet "$l: nothing recorded for $idle s"; else say ok quiet "$l: last record $idle s ago"; fi
  done
  [ -n "$some" ] || say alarm quiet "there is no record file"
fi
exit $worst
