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
for f in entropa-gate entropa-release; do
  cp "$prev/$f" "$prefix/bin/$f.new.$$"; chmod 755 "$prefix/bin/$f.new.$$"; mv -f "$prefix/bin/$f.new.$$" "$prefix/bin/$f"
done
sed "s/^version .*/version $version/" "$record" | SKIP="file $prev/" awk 'index($0, ENVIRON["SKIP"]) != 1' > "$record.new.$$"
mv -f "$record.new.$$" "$record"
rm -f "$prev/entropa-gate" "$prev/entropa-release" "$prev/VERSION" "$prev/SHA256SUMS"
echo "rolled back to entropa-gate $version (your keys and ledgers were not touched)"
