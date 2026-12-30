#!/bin/sh
# Backup and restore of one node directory (ledger and key), with a signed anchor and an optional config file.
#   sh node-backup.sh backup  NODE_DIR ARCHIVE [--config FILE]
#   sh node-backup.sh restore ARCHIVE NEW_DIR --sha256 HEX [--anchor FILE]
# THE ARCHIVE HOLDS THE PRIVATE KEY. Keep it as you keep the key, and encrypt it before it leaves the machine.
# For nodes of entropa-gate, and of entropa-platinum with the one shared key (platinum.key); not for one with a key for each ledger.
# Keep the printed sha256, and a later anchor, somewhere else: without them an older backup cannot be told from the newest.
# GATE names the entropa-gate program (default: entropa-gate on PATH, or else the one installed together with this script).
set -eu
umask 077
die() { echo "refused: $*" >&2; exit 1; }
if [ -z "${GATE:-}" ]; then
  GATE=entropa-gate
  # installed as PREFIX/share/entropa-gate/node-backup.sh, the program is PREFIX/bin/entropa-gate
  here=$(cd "$(dirname "$0")" && pwd)
  case "$here" in */share/entropa-gate) command -v "$GATE" >/dev/null 2>&1 || [ ! -x "$here/../../bin/entropa-gate" ] || GATE="$here/../../bin/entropa-gate" ;; esac
fi
# What an archive may hold. The one rule, judged on the archive itself, by backup (on the one it has just made) and by
# restore: no path leaving the archive or holding two dots in a row, and nothing but plain files and directories.
judge() {
  list=$(tar -tf "$1") || die "not a readable archive"
  case "$list" in /*|*"
/"*|*..*) die "the archive names a path outside itself, or a name with two dots in a row" ;; esac
  [ -z "$(tar -tvf "$1" | grep -v '^[-d]')" ] || die "the archive holds a link or a special file"
}
usage() { sed -n '2,8p' "$0" >&2; exit 2; }
[ $# -ge 3 ] || usage
cmd=$1; a=$2; b=$3; shift 3
config=""; want=""; outside=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case "$1" in --config) config=$2 ;; --sha256) want=$2 ;; --anchor) outside=$2 ;; *) usage ;; esac
  shift 2
done
command -v "$GATE" >/dev/null 2>&1 || die "the program $GATE was not found; name it: GATE=/path/to/entropa-gate sh $0 ..."
stage=""
trap '[ -z "$stage" ] || rm -rf "$stage"' EXIT
# a signal must end in that cleanup too: some shells do not run the EXIT trap when a signal kills them
trap 'exit 1' INT TERM HUP
case "$cmd" in
  backup)
    [ -d "$a/ledger" ] || die "not a node directory: $a"
    # what stands in the place of a key is named as the program names it; an empty folder is nothing
    there() { [ -h "$1" ] || [ -f "$1" ] || { [ -e "$1" ] && [ -n "$(ls -A "$1" 2>&1)" ]; }; }
    # as the program says it, before anything is copied
    [ ! -e "$a/platinum.key" ] || [ -f "$a/platinum.key" ] || die "cannot read the key file: platinum.key is a folder or another thing that is no file"
    if ! there "$a/platinum.key"; then
      for k in decisions evidence council; do
        ! there "$a/$k.key" || die "a node of entropa-platinum with a key for each ledger ($k.key), which entropa-gate does not read: this script cannot check or back it up; if it had a shared platinum.key too, put that one back"
      done
    fi
    [ -e "$a/platinum.key" ] || die "no key file (platinum.key), but files of a node are here: put the node's own key file back"
    [ ! -h "$a/platinum.key" ] || die "platinum.key is a link, and an archive holds none: put the key file itself in its place"
    [ ! -e "$b" ] || die "the archive already exists: $b"
    stage=$(mktemp -d)
    mkdir "$stage/in"
    cp -pR "$a" "$stage/in/node"
    # what a stopped key writer left (`.<key file>.tmp-<digits>-<digits>`: a second name of the key, or a key that never got its
    # name) does not go along; the node itself is not touched
    for f in "$stage/in/node"/.*.key.tmp-*; do
      [ ! -d "$f" ] || continue
      l=${f##*/}
      # the whole name is judged, one with a line break in it too
      case "$l" in *"
"*) continue ;; esac
      printf '%s\n' "$l" | grep -qxE '\.(platinum|decisions|evidence|council)\.key\.tmp-[0-9]+-[0-9]+' || continue
      rm -f "$f"
      echo "left out: $l (a leftover of a stopped key writer; it stays in the node directory)"
    done
    [ -z "$config" ] || cp "$config" "$stage/in/config"
    # the anchor is taken from the copy and the copy is checked: a copy cut by a writer at work is refused here
    "$GATE" anchor export --dir "$stage/in/node" --out "$stage/in/anchor" --signed >/dev/null || die "cannot anchor the copy (is the node being written to? try again)"
    "$GATE" check --dir "$stage/in/node" --anchor "$stage/in/anchor" --require-anchor >/dev/null || die "the copy does not check"
    tar -C "$stage/in" -cf "$stage/archive" .
    # an archive restore would refuse is no backup: it is judged before it is put where it was asked for
    judge "$stage/archive"
    mv "$stage/archive" "$b"
    echo "archive: $b"
    echo "sha256: $(sha256sum "$b" | cut -c1-64)"
    ;;
  restore)
    [ -n "$want" ] || die "give --sha256, the value printed when the archive was made"
    [ -f "$a" ] || die "no such archive: $a"
    [ ! -e "$b" ] || die "the target already exists: $b"
    [ "$(sha256sum "$a" | cut -c1-64)" = "$want" ] || die "the archive does not have that sha256"
    judge "$a"
    stage=$(mktemp -d "$(dirname "$b")/.restore.XXXXXX")
    tar -C "$stage" -xpf "$a"
    set -- --anchor "$stage/anchor"
    [ -z "$outside" ] || set -- "$@" --anchor "$outside"
    "$GATE" check --dir "$stage/node" "$@" --require-anchor >/dev/null || die "the restored ledger does not check (changed, or older than the anchor given)"
    mv "$stage" "$b"; stage=""
    echo "restored: $b/node"
    ;;
  *) usage ;;
esac
