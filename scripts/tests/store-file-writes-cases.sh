#!/usr/bin/env bash
# Cases for scripts/tests/store-file-writes.sh: it is run on a copy of the store crates' sources (a new git repository in a
# temporary directory, never this checkout) with one change each. It must accept the copy as it is and code that only looks like
# a file write (in a comment, a string or a test), and refuse a new create or replace in a function not listed, one more in a
# listed function, a listed one taken out, and a create in a new file.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(mktemp -d "${TMPDIR:-/tmp}/store-writes-cases.XXXXXX")"
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
copy() {
  local d="$W/$1"
  mkdir -p "$d"
  (cd "$HERE" && git ls-files crates/ledger/src crates/tiers/src crates/platinum/src crates/gate/src crates/nodecore/src scripts/tests/store-file-writes.sh) |
    while IFS= read -r f; do mkdir -p "$d/$(dirname "$f")"; cp "$HERE/$f" "$d/$f"; done
  echo "$d"
}
commit() { git -C "$1" init -q && git -C "$1" add -A && git -C "$1" -c user.name=t -c user.email=t@t commit -qm t; }
run() { bash "$1/scripts/tests/store-file-writes.sh" >/dev/null 2>&1; }
edit() { python3 - "$@" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path, encoding="utf-8").read()
if old not in s:
    sys.exit("case setup: text not found in " + path)
open(path, "w", encoding="utf-8").write(s.replace(old, new, 1))
PY
}
append() { printf '%s\n' "$2" >> "$1"; }

d=$(copy as-is); commit "$d"
if run "$d"; then ok "the sources as they are pass"; else bad "the sources as they are are refused"; fi

d=$(copy new-fn); append "$d/crates/tiers/src/append.rs" 'pub fn dump(p: &std::path::Path) { let _ = std::fs::write(p, b"x"); }'; commit "$d"
if run "$d"; then bad "a write in a function not listed is accepted"; else ok "a write in a function not listed is refused"; fi

d=$(copy more); edit "$d/crates/gate/src/work.rs" 'fn replace_file(dir: &Path, name: &str, bytes: &[u8]) -> Res<()> {' 'fn replace_file(dir: &Path, name: &str, bytes: &[u8]) -> Res<()> {
    let _ = std::fs::rename(dir.join("a"), dir.join("b"));'; commit "$d"
if run "$d"; then bad "a third rename in a function listed with two is accepted"; else ok "one more call of a listed kind in a listed function is refused"; fi

d=$(copy extra-rename); edit "$d/crates/gate/src/work.rs" 'fn plain_dir(p: &Path) -> bool {' 'fn plain_dir(p: &Path) -> bool {
    let _ = std::fs::rename(p, p);'; commit "$d"
if run "$d"; then bad "a rename added to a function with no listed rename is accepted"; else ok "a rename added to an existing function is refused"; fi

d=$(copy rename-with); edit "$d/crates/gate/src/work.rs" 'fn plain_dir(p: &Path) -> bool {' 'fn plain_dir(p: &Path) -> bool {
    let _ = rustix::fs::renameat_with(CWD, p, CWD, p, RenameFlags::empty());'; commit "$d"
if run "$d"; then bad "a rename with flags in a function not listed for it is accepted"; else ok "a rename with flags in a function not listed for it is refused"; fi

d=$(copy removed); edit "$d/crates/gate/src/plant.rs" 'std::fs::rename(' 'std::fs::copy('; commit "$d"
if run "$d"; then bad "a listed call taken out (or changed in kind) is accepted"; else ok "a listed call taken out or changed in kind is refused"; fi

d=$(copy new-file); mkdir -p "$d/crates/ledger/src"; printf '%s\n' 'pub fn save(p: &std::path::Path) -> std::io::Result<std::fs::File> { std::fs::File::create(p) }' > "$d/crates/ledger/src/extra.rs"; commit "$d"
if run "$d"; then bad "a create in a new file of a store crate is accepted"; else ok "a create in a new file is refused"; fi

d=$(copy look-alikes); append "$d/crates/tiers/src/append.rs" '// std::fs::write(p, b) in a comment
/// std::fs::rename(a, b) in a doc comment
pub fn names() -> &'"'"'static str { "std::fs::write( and .create(true) in a string" }
#[cfg(test)]
mod look_alike_tests {
    #[test]
    fn t() { let _ = std::fs::write(std::env::temp_dir().join("x"), b"x"); }
}'; commit "$d"
if run "$d"; then ok "writes in comments, strings and tests pass"; else bad "a write in a comment, a string or a test is refused"; fi

d=$(copy untracked); commit "$d"; printf '%s\n' 'pub fn z(p: &std::path::Path) { let _ = std::fs::write(p, b"x"); }' > "$d/crates/gate/src/untracked.rs"
if run "$d"; then ok "an untracked file is not scanned"; else bad "an untracked file is scanned"; fi

exit $fail
