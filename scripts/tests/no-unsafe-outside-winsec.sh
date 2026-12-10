#!/usr/bin/env bash
# Guard: the word `unsafe` may appear in Rust code only under crates/winsec (the one crate allowed to hold unsafe code, Windows only).
# Strict on purpose: any `unsafe` token in a tracked .rs file elsewhere fails, except inside a one-line string literal or a line comment (`//`), so a doc line or a static check may
# name it. Also checks that every other crate keeps the workspace lints (which forbid unsafe code) and that winsec denies unsafe
# operations inside unsafe functions and undocumented unsafe blocks.
# Usage: scripts/tests/no-unsafe-outside-winsec.sh [ROOT]   (default: this repository)
set -u
ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
cd "$ROOT" || exit 2
fails=0
files=$(git ls-files '*.rs' 2>/dev/null || find . -name '*.rs' -not -path './target/*' | sed 's|^\./||')
for f in $files; do
  case "$f" in crates/winsec/*) continue ;; esac
  # drop line comments, then look for the token
  hits=$(sed -e 's/"\(\\.\|[^"\\]\)*"/""/g' -e 's|//.*$||' "$f" | grep -n -w 'unsafe' || true)
  if [ -n "$hits" ]; then
    printf 'FAIL unsafe outside crates/winsec: %s\n%s\n' "$f" "$hits"
    fails=$((fails + 1))
  fi
done
for m in crates/*/Cargo.toml; do
  case "$m" in crates/winsec/*) continue ;; esac
  ws=no; own=no
  sed -n '/^\[lints\]/,/^\[/p' "$m" | grep -q '^workspace = true' && ws=yes
  sed -n '/^\[lints\.rust\]/,/^\[/p' "$m" | grep -q '^unsafe_code = "forbid"' && own=yes
  # the one named exception: bundle-verify's #[no_mangle] exports trip the unsafe_code lint, so it uses "deny"; it holds no unsafe token
  # (the text check above covers it like every other crate)
  if [ "$m" = crates/bundle-verify/Cargo.toml ]; then
    sed -n '/^\[lints\.rust\]/,/^\[/p' "$m" | grep -q '^unsafe_code = "deny"' && own=yes
  fi
  if [ "$ws" = no ] && [ "$own" = no ]; then
    echo "FAIL $m neither uses the workspace lints nor forbids unsafe code itself"; fails=$((fails + 1))
  fi
done
grep -q '^unsafe_code = "forbid"' Cargo.toml || { echo "FAIL the workspace no longer forbids unsafe code"; fails=$((fails + 1)); }
w=crates/winsec/Cargo.toml
grep -q '^unsafe_op_in_unsafe_fn = "deny"' "$w" || { echo "FAIL $w: unsafe_op_in_unsafe_fn is not deny"; fails=$((fails + 1)); }
grep -q '^undocumented_unsafe_blocks = "deny"' "$w" || { echo "FAIL $w: undocumented_unsafe_blocks is not deny"; fails=$((fails + 1)); }
grep -q 'cfg_attr(not(windows), forbid(unsafe_code))' crates/winsec/src/lib.rs || { echo "FAIL winsec does not forbid unsafe off Windows"; fails=$((fails + 1)); }
echo "RESULT: $fails failed"
[ "$fails" = 0 ]
