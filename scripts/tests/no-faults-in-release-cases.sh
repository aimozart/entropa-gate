#!/usr/bin/env bash
# Cases for scripts/tests/no-faults-in-release.sh: it is run on a copy of the manifests (a new git repository in a temporary
# directory, never this checkout) with one change each, and must refuse every change that could turn a test-only ledger feature
# (`faults`, `sync-seam`) on outside the tests, and accept the copy as it is.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(mktemp -d "${TMPDIR:-/tmp}/no-faults-cases.XXXXXX")"
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
copy() {
  local d="$W/$1"
  mkdir -p "$d"
  (cd "$HERE" && git ls-files Cargo.toml '*/Cargo.toml' crates/ledger/src/lib.rs scripts/tests/no-faults-in-release.sh) |
    while IFS= read -r f; do mkdir -p "$d/$(dirname "$f")"; cp "$HERE/$f" "$d/$f"; done
  echo "$d"
}
commit() { git -C "$1" init -q && git -C "$1" add -A && git -C "$1" -c user.name=t -c user.email=t@t commit -qm t; }
run() { bash "$1/scripts/tests/no-faults-in-release.sh" >/dev/null 2>&1; }
edit() { python3 - "$@" <<'PY'
import sys, re
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path, encoding="utf-8").read()
if old not in s:
    sys.exit("case setup: text not found in " + path)
open(path, "w", encoding="utf-8").write(s.replace(old, new, 1))
PY
}

d=$(copy as-is); commit "$d"
if run "$d"; then ok "the manifests as they are pass"; else bad "the manifests as they are are refused"; fi

d=$(copy dep); edit "$d/crates/tiers/Cargo.toml" 'entropa-ledger = { path = "../ledger" }' 'entropa-ledger = { path = "../ledger", features = ["sync-seam"] }' && commit "$d"
if run "$d"; then bad "sync-seam turned on in a [dependencies] entry is accepted"; else ok "sync-seam in a [dependencies] entry is refused"; fi

d=$(copy default); edit "$d/crates/ledger/Cargo.toml" 'default = ["signing", "engine"]' 'default = ["signing", "engine", "sync-seam"]' && commit "$d"
if run "$d"; then bad "sync-seam in the ledger's default features is accepted"; else ok "sync-seam in default features is refused"; fi

d=$(copy other); edit "$d/crates/egress/Cargo.toml" '[dependencies]' $'[dependencies]\nentropa-ledger = { path = "../ledger", features = ["sync-seam"] }' && commit "$d"
if run "$d"; then bad "sync-seam turned on by another crate is accepted"; else ok "sync-seam turned on by a crate not listed is refused"; fi

d=$(copy noerr); edit "$d/crates/ledger/src/lib.rs" 'feature = "sync-seam"' 'feature = "sync-seam-x"' 2>/dev/null; commit "$d"
if run "$d"; then bad "a ledger without the release compile_error! for sync-seam is accepted"; else ok "a missing release compile_error! for sync-seam is refused"; fi

d=$(copy faults); edit "$d/crates/tiers/Cargo.toml" 'entropa-ledger = { path = "../ledger" }' 'entropa-ledger = { path = "../ledger", features = ["faults"] }' && commit "$d"
if run "$d"; then bad "faults turned on in a [dependencies] entry is accepted"; else ok "faults in a [dependencies] entry is refused (unchanged)"; fi

exit $fail
