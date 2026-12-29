#!/bin/sh
# Upgrades an existing install: the same checks and options as install.sh, refused where nothing is installed. The version
# being replaced is saved for rollback.sh. A package older than the installed version is refused unless --allow-downgrade is
# given. Never touches keys or ledgers.
#   sh ./upgrade.sh --minisign-pubkey KEY [--prefix DIR] [--allow-downgrade]   or   --pubkey HEX
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix="${HOME:-}/.local"; prev=""; older=0
# the arguments for install.sh are all of them but --allow-downgrade, which is this script's own
n=$#
while [ "$n" -gt 0 ]; do
  a=$1; shift; n=$((n - 1))
  [ "$prev" = "--prefix" ] && prefix=$a
  prev=$a
  if [ "$a" = "--allow-downgrade" ]; then older=1; else set -- "$@" "$a"; fi
done
[ -f "$prefix/share/entropa-gate/install-record" ] || { echo "upgrade refused: nothing is installed under $prefix (use install.sh)" >&2; exit 1; }
# The VERSION file is read as install.sh reads it, which then checks it with the rest of the package before writing anything.
clean() { head -1 "$1" | tr -cd '0-9A-Za-z._+-' | cut -c1-40; }
new=$(clean "$here/VERSION")
old=$(sed -n 's/^version //p' "$prefix/share/entropa-gate/install-record" | head -1)
# in version order a candidate (1.0.0-rc.1) comes before its release: '~' sorts before the end of the text
key() { printf '%s\n' "$1" | sed 's/-/~/'; }
if [ "$older" = 0 ] && [ -n "$new" ] && [ -n "$old" ] && [ "$new" != "$old" ] &&
   [ "$( { key "$new"; key "$old"; } | LC_ALL=C sort -V | head -1)" = "$(key "$new")" ]; then
  echo "upgrade refused: this package ($new) is older than the installed version ($old); pass --allow-downgrade if you mean to go back, or use rollback.sh" >&2
  exit 1
fi
exec sh "$here/install.sh" "$@"
