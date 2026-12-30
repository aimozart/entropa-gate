#!/bin/sh
# Puts back the version that the last upgrade replaced, with the scripts that came with it, after checking the saved files against
# their saved hashes. One step only. Never touches keys, ledgers or any node directory.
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
nl='
'
scripts=""; gone="" # the scripts to put back; those the saved version did not have
for f in uninstall.sh rollback.sh node-backup.sh; do
  if grep -q "^[0-9a-f]*  $f\$" "$prev/SHA256SUMS"; then scripts="$scripts $f"; else gone="$gone $f"; fi
done
[ -n "$scripts" ] || gone="" # saved by an installer that kept the programs only: the scripts stay
files="$prefix/bin/entropa-gate
$prefix/bin/entropa-release"
for f in $scripts; do files="$files$nl$here/$f"; done
files="$files$nl$record"
moved=""
lines() { printf '%s\n' "$1" | sed '/^$/d'; }
cleanup() {
  rc=$?; [ $rc -ne 0 ] || exit 0
  trap - EXIT; set +e
  lines "$moved" | { lost=0; while IFS= read -r p; do if [ -e "$p.old.$$" ]; then mv -f "$p.old.$$" "$p" || lost=1; else rm -f "$p" || lost=1; fi; done; exit $lost; }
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
for f in $scripts; do cp "$prev/$f" "$here/$f.new.$$"; chmod 755 "$here/$f.new.$$"; done
h=$(sha256sum < "$prev/entropa-gate"); sum=${h%% *}
drop=$nl; for f in $gone; do drop="${drop}file $here/$f$nl"; done
body=$(V="$version" H="$sum" SKIP="file $prev/" DROP="$drop" awk '
  index($0, ENVIRON["SKIP"]) == 1 || /^sha256 / || index(ENVIRON["DROP"], "\n" $0 "\n") { next }
  /^version / { print "version " ENVIRON["V"]; print "sha256 " ENVIRON["H"]; next }
  { print }' "$record")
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
for f in $gone; do rm -f "$here/$f"; done
rm -f "$prev/entropa-gate" "$prev/entropa-release" "$prev/VERSION" "$prev/SHA256SUMS"
# also one that an earlier upgrade saved and the last one did not
for f in uninstall.sh rollback.sh node-backup.sh; do rm -f "$prev/$f"; done
rmdir "$prev" 2>/dev/null || true
echo "rolled back to entropa-gate $version (your keys and ledgers were not touched), sha256 $(printf '%s\n' "$sum" | cut -c1-12)"
[ -n "$scripts" ] || echo "the installed scripts (backup, rollback, uninstall) are still those of the newer version: an older installer did not save them"
