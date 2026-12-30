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
# What a stopped key writer left beside a key (a second name of it, or a key that never got its name) does not go along, and is named.
d="$W/left"; n="$d/node"
mkdir -p "$n/ledger" && echo key > "$n/platinum.key" && ln "$n/platinum.key" "$n/.platinum.key.tmp-4242-0"
for k in decisions evidence council; do echo other > "$n/.$k.key.tmp-7-1"; done
# names of another form, or below: they are not such leftovers
others=(.platinum.key.tmp-4242-x .platinum.key.tmp-4242 .platinum.key.tmp-4242-0.bak .other.key.tmp-1-1 platinum.key.tmp-1-1 ledger/.platinum.key.tmp-1-1)
for o in "${others[@]}"; do echo x > "$n/$o"; done
# names of two lines, one of them like such a leftover
nl='.two
.platinum.key.tmp-9-9' ln='.platinum.key.tmp-9-9
two'
echo x > "$n/$nl"; echo x > "$n/$ln"
was=$(cd "$n" && find . | sort)
out=$(sh "$B" backup "$n" "$d/a.tar" 2>&1) || bad "leftovers: no backup: $out"
held=$(tar -tf "$d/a.tar" | sed -n 's|^\./node/||p')
for l in .platinum.key.tmp-4242-0 .decisions.key.tmp-7-1 .evidence.key.tmp-7-1 .council.key.tmp-7-1; do
  if printf '%s\n' "$held" | grep -qxF -- "$l"; then bad "leftovers: the archive holds $l"; fi
  printf '%s\n' "$out" | grep -qF -- "left out: $l " || bad "leftovers: $l is not named"
done
for o in platinum.key "${others[@]}"; do printf '%s\n' "$held" | grep -qxF -- "$o" || bad "leftovers: the archive lacks $o"; done
sh "$B" restore "$d/a.tar" "$d/r" --sha256 "$(sha256sum "$d/a.tar" | cut -c1-64)" >/dev/null 2>&1 || bad "leftovers: the archive does not restore"
[ -f "$d/r/node/$nl" ] && [ -f "$d/r/node/$ln" ] || bad "leftovers: the archive lacks a name of two lines"
[ "$(printf '%s\n' "$out" | grep -c '^left out: ')" = 4 ] || bad "leftovers: other names are called left out"
[ "$(cd "$n" && find . | sort)" = "$was" ] || bad "leftovers: the node was changed"
# A node with a key for each ledger, which the gate program does not read, is refused by name before anything is copied.
for k in decisions evidence council; do
  d="$W/each-$k"; mkdir -p "$d/node/ledger"; echo key > "$d/node/$k.key"
  if out=$(sh "$B" backup "$d/node" "$d/a.tar" 2>&1); then bad "a node with $k.key only: backed up"; fi
  case "$out" in "refused: "*entropa-platinum*"put that one back"*) ;; *) bad "a node with $k.key only: $out" ;; esac
  [ ! -e "$d/a.tar" ] || bad "a node with $k.key only: an archive was left"
done
# What stands in the place of a key is named as the gate program names it, before anything is copied: TMPDIR stays empty.
refuses() { # $1 what, $2 node, $3 words of the refusal
  local out tmp="$W/tmp-$1"; mkdir "$tmp"
  # a copy is seen even though the script takes it away: this one cannot be made
  chmod 500 "$tmp"
  if out=$(TMPDIR="$tmp" sh "$B" backup "$2" "$W/$1.tar" 2>&1); then bad "$1: backed up"; fi
  case "$out" in "refused: "*"$3"*) ;; *) bad "$1: $out" ;; esac
  [ ! -e "$W/$1.tar" ] || bad "$1: an archive was left"
}
new() { mkdir -p "$W/$1/ledger"; echo records > "$W/$1/ledger/records.log"; echo "$W/$1"; }
d=$(new empty-folder); mkdir "$d/decisions.key"; refuses "an-empty-folder" "$d" "put the node's own key file back"
d=$(new dead-link); echo key > "$d/decisions.key"; ln -s nowhere "$d/platinum.key"; refuses "a-dead-link" "$d" "put the node's own key file back"
d=$(new link); echo key > "$d/decisions.key"; ln -s decisions.key "$d/platinum.key"; refuses "a-link" "$d" "platinum.key is a link"
d=$(new shared-is-a-folder); echo key > "$d/decisions.key"; mkdir "$d/platinum.key"; refuses "the-shared-key-is-an-empty-folder" "$d" "cannot read the key file"
d=$(new shared-is-full); mkdir "$d/platinum.key"; echo key > "$d/platinum.key/key"; refuses "the-shared-key-is-a-folder" "$d" "cannot read the key file"
d=$(new no-key); refuses "no-key" "$d" "put the node's own key file back"
[ $fail -ne 0 ] || ok "backup and restore agree on $(ls "$W/c" | wc -l) node directories"
echo "work directory: $W"
exit $fail
