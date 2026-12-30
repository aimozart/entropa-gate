#!/bin/sh
# Upgrades an existing install: the same checks and options as install.sh, refused where nothing is installed. The version
# being replaced is saved for rollback.sh. As with install.sh, a package older than the installed version is refused unless
# --allow-downgrade is given. Never touches keys or ledgers.
#   sh ./upgrade.sh --minisign-pubkey KEY [--prefix DIR] [--allow-downgrade]   or   --pubkey HEX
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix="${HOME:-}/.local"; prev=""
for a in "$@"; do
  [ "$prev" = "--prefix" ] && prefix=$a
  prev=$a
done
[ -f "$prefix/share/entropa-gate/install-record" ] || { echo "upgrade refused: nothing is installed under $prefix (use install.sh)" >&2; exit 1; }
ENTROPA_GATE_UPGRADE=1; export ENTROPA_GATE_UPGRADE # only so that a refusal is called what it is
exec sh "$here/install.sh" "$@"
