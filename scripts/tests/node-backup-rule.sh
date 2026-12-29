#!/usr/bin/env bash
# Property: a node backup succeeds exactly when a restore of what it would archive succeeds, so no backup is reported that
# cannot be restored. Node directories with odd entries are generated (names with two dots, FIFOs, sockets, hard and
# symbolic links, odd but harmless names). A stand-in replaces the gate program: the rule under test is about what an archive
# may hold, not about the ledger. Device files cannot be made without privileges and are not generated.
set -u
cd "$(dirname "$0")/../.."
B="$PWD/scripts/node-backup.sh"
W=$(mktemp -d)
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
cat > "$W/gate" <<'G'
#!/bin/sh
[ "$1" != anchor ] || while [ $# -gt 0 ]; do [ "$1" != --out ] || echo anchor > "$2"; shift; done
exit 0
G
chmod 700 "$W/gate"
export GATE="$W/gate"

put() { # $1 node, $2 kind, $3 number
  local n=$1/ledger i=$3
  case "$2" in
    plain)     echo x > "$n/plain $i" ;;
    dash)      echo x > "$n/-dash$i" ;;
    dotfile)   echo x > "$n/.hidden$i" ;;
    deep)      mkdir -p "$n/d$i/e/f" && echo x > "$n/d$i/e/f/g" ;;
    newline)   echo x > "$n/two
lines$i" ;;
    dotdot)    echo x > "$n/notes..old$i" ;;
    dotdotdir) mkdir -p "$n/old..$i" ;;
    dots3)     echo x > "$n/...$i" ;;
    fifo)      mkfifo "$n/fifo$i" ;;
    socket)    python3 -I -c 'import socket,os,sys; os.chdir(sys.argv[1]); socket.socket(socket.AF_UNIX).bind(sys.argv[2])' "$n" "sock$i" ;;
    hard)      ln "$1/platinum.key" "$n/hard$i" ;;
    symin)     ln -s ../platinum.key "$n/sym$i" ;;
    symout)    ln -s /etc/hostname "$n/out$i" ;;
  esac
}
KINDS=(plain dash dotfile deep newline dotdot dotdotdir dots3 fifo socket hard symin symout)
case_of() { # $1 case name, then the kinds
  local name=$1 d="$W/c/$1" i=0 k; shift
  mkdir -p "$d/node/ledger" && echo key > "$d/node/platinum.key" && echo records > "$d/node/ledger/records.log"
  for k in "$@"; do i=$((i + 1)); put "$d/node" "$k" "$i"; done
  # what a backup would archive, packed without any judgement
  mkdir -p "$d/ref" && cp -pR "$d/node" "$d/ref/node" && echo anchor > "$d/ref/anchor" && tar -C "$d/ref" -cf "$d/ref.tar" . 2>/dev/null
  local h; h=$(sha256sum "$d/ref.tar" | cut -c1-64)
  local restorable=no backed=no out
  sh "$B" restore "$d/ref.tar" "$d/from-ref" --sha256 "$h" >/dev/null 2>&1 && restorable=yes
  out=$(timeout 30 sh "$B" backup "$d/node" "$d/a.tar" 2>&1) && backed=yes
  if [ "$backed" != "$restorable" ]; then bad "$name ($*): backup $backed, restorable $restorable"; return; fi
  if [ $backed = yes ]; then
    sh "$B" restore "$d/a.tar" "$d/r" --sha256 "$(sha256sum "$d/a.tar" | cut -c1-64)" >/dev/null 2>&1 || bad "$name ($*): its own archive does not restore"
  else
    [ ! -e "$d/a.tar" ] || bad "$name ($*): refused, but an archive was left"
    case "$out" in *"refused: "*) ;; *) bad "$name ($*): no refusal message" ;; esac
  fi
}
for k in "${KINDS[@]}"; do case_of "one-$k" "$k"; done
RANDOM=1606
for c in $(seq 1 60); do
  set --
  for _ in $(seq 1 $((RANDOM % 4 + 1))); do set -- "$@" "${KINDS[$((RANDOM % ${#KINDS[@]}))]}"; done
  case_of "mix-$c" "$@"
done
[ $fail -ne 0 ] || ok "backup and restore agree on $(ls "$W/c" | wc -l) node directories"
echo "work directory: $W"
exit $fail
