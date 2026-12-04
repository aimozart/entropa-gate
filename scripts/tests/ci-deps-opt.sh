#!/usr/bin/env bash
# CI-SPEED lever A: dependencies are built optimised in debug and test builds (the workspace's own crates stay unoptimised, so their debug
# assertions and overflow checks stay on). Measured: try/tests/contract.rs 670 s -> 209 s on the same machine with no test change.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
v="$(python3 - <<'PY'
import re
t = open("Cargo.toml").read()
m = re.search(r'^\[profile\.dev\.package\."\*"\]\s*\n((?:[^\[\n].*\n?)*)', t, re.M)
if not m:
    print("missing")
else:
    o = re.search(r'^\s*opt-level\s*=\s*(\d)', m.group(1), re.M)
    print(o.group(1) if o else "no-opt-level")
PY
)"
case "$v" in
  1|2|3) ok "dependencies are optimised in debug builds (opt-level $v)";;
  *) bad "Cargo.toml has no [profile.dev.package.\"*\"] opt-level >= 1 ($v)";;
esac
# our own crates must stay unoptimised in the dev profile (their debug assertions and overflow checks stay on)
python3 - <<'PY' && ok "the workspace's own dev profile is not optimised" || bad "the workspace's own dev profile sets opt-level"
import re, sys
t = open("Cargo.toml").read()
m = re.search(r'^\[profile\.dev\]\s*\n((?:[^\[\n].*\n?)*)', t, re.M)
sys.exit(1 if m and re.search(r'^\s*opt-level\s*=\s*[1-3s]', m.group(1), re.M) else 0)
PY
exit $fail
