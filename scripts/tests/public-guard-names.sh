#!/usr/bin/env bash
# The public guard refuses a compiled Python file by its name: such a file holds the path of the folder it was compiled in, and the
# guard does not read the content of a binary file. Everything is tried in throwaway repositories.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
says() { # what the guard says of a repository that tracks the one file $1
  local d; d="$(mktemp -d "${TMPDIR:-/tmp}/pubguard.XXXXXX")"; mkdir -p "$d/$(dirname "$1")"; printf 'x\n' > "$d/$1"
  git -C "$d" init -q; git -C "$d" add -f "$1"; bash scripts/public-guard.sh "$d" 2>&1
}
for p in tools/__pycache__/x.cpython-312.pyc __pycache__/y x.pyc a/b.pyc; do
  if out="$(says "$p")"; then bad "not refused: $p"
  elif grep -qxF "  $p" <<< "$out"; then ok "refused by name: $p"
  else bad "refused without its name: $p"; fi
done
# controls: names that only look like it
for p in tools/x.py docs/pyc.md a/pycache/x b.pyc.md; do
  if out="$(says "$p")"; then ok "not refused: $p"; else bad "refused: $p: $out"; fi
done
exit $fail
