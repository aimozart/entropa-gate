#!/usr/bin/env bash
# Operator drills on throwaway nodes under DRILL_WORK, with keys made at run time: backup and restore, clock jumps, key
# rotation. Needs a built entropa-gate (DRILL_GATE, default target/release/entropa-gate).
# DRILL_BACKUP is for testing this drill only (to run it against another copy of the backup script); no shipped path uses it.
set -u
cd "$(dirname "$0")/../.."
GATE="${DRILL_GATE:-${CARGO_TARGET_DIR:-target}/release/entropa-gate}"
W="${DRILL_WORK:-$(mktemp -d)}"
B="${DRILL_BACKUP:-scripts/node-backup.sh}"
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
[ -x "$GATE" ] || { bad "build first: cargo build --release -p entropa-gate"; exit 1; }
export TMPDIR="$W/tmp"; mkdir -p "$TMPDIR"
rec() { # $1 node, $2 time, $3 run id
  printf '{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"%s","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":%s}' "$3" "$2" | "$GATE" record --dir "$1" >/dev/null 2>&1; }
chk() { "$GATE" check --dir "$@" >/dev/null 2>&1; }
flip() { python3 -I -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]^=1; open(p,"wb").write(b)' "$1"; }
sum() { sha256sum "$1" | cut -c1-64; }
bk() { GATE="$GATE" sh "$B" "$@" 2>&1; }

echo "== backup and restore"
N="$W/node"; "$GATE" init --dir "$N" >/dev/null && rec "$N" 1700000000 a && rec "$N" 1700000001 b || bad "setup"
echo '{"org_name":"Example"}' > "$W/config.json"
o=$(bk backup "$N" "$W/b1.tar" --config "$W/config.json") && ok "backup" || bad "backup: $o"
[ "$(stat -c %a "$W/b1.tar" 2>/dev/null)" = 600 ] && ok "the archive is readable by its owner only" || bad "archive mode"
H=$(sum "$W/b1.tar" 2>/dev/null)
o=$(bk backup "$N" "$W/b1.tar") ; echo "$o" | grep -q "refused: .*exists" && ok "an existing archive is not overwritten" || bad "existing archive: $o"
o=$(bk restore "$W/b1.tar" "$W/r1" --sha256 "$H") && ok "restore" || bad "restore: $o"
chk "$W/r1/node" --anchor "$W/r1/anchor" --require-anchor && ok "the restored ledger checks" || bad "the restored ledger does not check"
[ "$(stat -c %a "$W/r1/node/platinum.key" 2>/dev/null)" = 600 ] && ok "the restored key is private" || bad "key mode"
cmp -s "$W/config.json" "$W/r1/config" && ok "the config is restored" || bad "config"
rec "$W/r1/node" 1700000002 c && ok "the restored node records" || bad "the restored node cannot record"
cp "$W/b1.tar" "$W/bad.tar" 2>/dev/null; flip "$W/bad.tar" 2>/dev/null
o=$(bk restore "$W/bad.tar" "$W/r2" --sha256 "$H"); [ $? -ne 0 ] && [ ! -e "$W/r2" ] && echo "$o" | grep -q "^refused:" && ok "a changed archive is refused" || bad "a changed archive: $o"
mkdir -p "$W/re" && tar -xf "$W/b1.tar" -C "$W/re" 2>/dev/null && flip "$W/re/node/ledger/records.log" && tar -C "$W/re" -cf "$W/re.tar" .
o=$(bk restore "$W/re.tar" "$W/r3" --sha256 "$(sum "$W/re.tar")"); [ $? -ne 0 ] && [ ! -e "$W/r3" ] && echo "$o" | grep -q "^refused:" && ok "a changed ledger with a new hash is refused" || bad "changed ledger: $o"
rec "$N" 1700000003 d; "$GATE" anchor export --dir "$N" --out "$W/newer.anchor" --signed >/dev/null
o=$(bk restore "$W/b1.tar" "$W/r4" --sha256 "$H" --anchor "$W/newer.anchor"); [ $? -ne 0 ] && [ ! -e "$W/r4" ] && echo "$o" | grep -q "^refused:" && ok "an older backup is refused against a newer anchor kept elsewhere" || bad "rollback: $o"
ls -A "$TMPDIR" | grep -q . && bad "the script left files in its temporary directory" || ok "no temporary files left"

echo "== an interrupted backup or restore leaves no copy of the key"
# /bin/sh and bash differ in what runs when a signal ends a script, so both are tried
for shell in /bin/sh "$(command -v bash)"; do
  for sig in INT TERM HUP; do
    t="$(basename "$shell")-$sig"; d="$W/int-$t"; mkdir -p "$d/tmp"
    # a stand-in for the program: it notes how many staged key copies exist, then signals the script
    printf '#!/bin/sh\nfind "%s" -name platinum.key | wc -l > "%s/seen"\nkill -%s "$PPID"\n' "$d" "$d" "$sig" > "$d/gate"; chmod 700 "$d/gate"
    for what in backup restore; do
      : > "$d/seen"
      if [ $what = backup ]; then o=$(TMPDIR="$d/tmp" GATE="$d/gate" "$shell" "$B" backup "$N" "$d/a.tar" 2>&1); r=$?; made="$d/a.tar"
      else o=$(GATE="$d/gate" "$shell" "$B" restore "$W/b1.tar" "$d/r" --sha256 "$H" 2>&1); r=$?; made="$d/r"; fi
      seen=$(cat "$d/seen"); left=$(find "$d" -name platinum.key | wc -l)
      [ "${seen:-0}" -ge 1 ] && [ $r -ne 0 ] && [ "$left" = 0 ] && [ ! -e "$made" ] && ok "$what under $(basename "$shell") stopped by $sig leaves no copy" || bad "$what under $(basename "$shell") stopped by $sig: seen ${seen:-0}, exit $r, $left key copies left"
    done
  done
done

echo "== clock jumps"
C="$W/clock"; "$GATE" init --dir "$C" >/dev/null
rec "$C" 1700000000 t0 && "$GATE" anchor export --dir "$C" --out "$W/c0.anchor" --signed >/dev/null || bad "setup"
rec "$C" 2015000000 fwd && ok "a jump ten years ahead is recorded" || bad "forward jump refused"
rec "$C" 1000 back && ok "a jump back is recorded" || bad "backward jump refused"
rec "$C" 1700000001 again && ok "recording goes on after the jumps" || bad "after jumps"
rec "$C" 9007199254740992 huge && bad "a time above 2^53-1 was recorded" || ok "a time above 2^53-1 is refused"
"$GATE" verify --dir "$C" >/dev/null 2>&1 && chk "$C" && ok "the ledger verifies and checks after the jumps" || bad "does not verify after jumps"
chk "$C" --anchor "$W/c0.anchor" --require-anchor && ok "an anchor from before the jumps still matches" || bad "old anchor"

echo "== key rotation"
O="$W/old"; "$GATE" init --dir "$O" >/dev/null && rec "$O" 1700000000 k1 && "$GATE" anchor export --dir "$O" --out "$W/old.anchor" --signed >/dev/null || bad "setup"
old_id=$("$GATE" status --dir "$O" | sed -n 's/^key_id: //p')
"$GATE" init --dir "$W/new" >/dev/null && rec "$W/new" 1700000100 k2 || bad "new node"
new_id=$("$GATE" status --dir "$W/new" | sed -n 's/^key_id: //p')
[ -n "$old_id" ] && [ "$old_id" != "$new_id" ] && ok "the new node has another key" || bad "same key"
"$GATE" verify --dir "$W/new" --log-key "$old_id" >/dev/null 2>&1 && bad "the new node passed the old pin" || ok "the old pin refuses the new node"
"$GATE" verify --dir "$O" --log-key "$old_id" >/dev/null 2>&1 && chk "$O" --anchor "$W/old.anchor" && ok "the retired ledger still verifies with its key" || bad "retired ledger"
cp -r "$O" "$W/swapped" && cp "$W/new/platinum.key" "$W/swapped/platinum.key"
"$GATE" verify --dir "$W/swapped" >/dev/null 2>&1 && bad "a ledger verified under a swapped key" || ok "a key swapped in place is refused"
echo "work directory: $W"
exit $fail
