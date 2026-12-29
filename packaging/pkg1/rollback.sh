#!/bin/sh
# Puts back the version that the last upgrade replaced, after checking the saved files against their saved hashes. One step
# only. Never touches keys, ledgers or any node directory.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
record="$here/install-record"; prev="$here/previous"
die() { echo "rollback refused: $*" >&2; exit 1; }
[ -f "$record" ] || die "no install record next to this script"
prefix=$(sed -n 's/^prefix //p' "$record" | head -1)
case "$prefix" in /*) ;; *) die "the record has no prefix" ;; esac
[ -f "$prev/SHA256SUMS" ] || die "no earlier version is saved"
(cd "$prev" && sha256sum -c SHA256SUMS --quiet >/dev/null 2>&1) || die "a saved file does not match its saved hash"
version=$(head -1 "$prev/VERSION" | tr -cd '0-9A-Za-z._+-' | cut -c1-40)
[ -n "$version" ] || die "the saved version is empty"
# every file is written next to its place first; they are renamed into place only when all are written, the record last
files="$prefix/bin/entropa-gate
$prefix/bin/entropa-release
$record"
moved=""
lines() { printf '%s\n' "$1" | sed '/^$/d'; }
cleanup() {
  rc=$?; [ $rc -ne 0 ] || exit 0
  trap - EXIT; set +e
  lines "$moved" | { lost=0; while IFS= read -r p; do mv -f "$p.old.$$" "$p" || lost=1; done; exit $lost; }
  lost=$?
  lines "$files" | while IFS= read -r p; do rm -f "$p.new.$$"; [ "$lost" != 0 ] || rm -f "$p.old.$$"; done
  if [ "$lost" != 0 ]; then echo "rollback failed and not every file could be put back: copies are under $prefix with names ending .old.$$" >&2
  else echo "rollback failed; the installed files are as they were" >&2; fi
  exit $rc
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for f in entropa-gate entropa-release; do
  cp "$prev/$f" "$prefix/bin/$f.new.$$"; chmod 755 "$prefix/bin/$f.new.$$"
done
body=$(sed "s/^version .*/version $version/" "$record" | SKIP="file $prev/" awk 'index($0, ENVIRON["SKIP"]) != 1')
[ -n "$body" ] || die "the record could not be rewritten"
printf '%s\n' "$body" | tee "$record.new.$$" >/dev/null
set -f; oifs=$IFS; IFS='
'
for p in $files; do
  [ ! -d "$p" ] || die "$p is a directory"
  [ ! -e "$p" ] || ln "$p" "$p.old.$$" 2>/dev/null || cp -p "$p" "$p.old.$$"
  mv -f "$p.new.$$" "$p"
  moved="$moved
$p"
done
trap - EXIT
for p in $files; do rm -f "$p.old.$$"; done
IFS=$oifs; set +f
rm -f "$prev/entropa-gate" "$prev/entropa-release" "$prev/VERSION" "$prev/SHA256SUMS"
echo "rolled back to entropa-gate $version (your keys and ledgers were not touched)"
