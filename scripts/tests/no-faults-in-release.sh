#!/usr/bin/env bash
# The `faults` test feature aborts the process at named points of the ledger write path. It must never reach a shipped build:
# the ledger refuses to compile with it in a release build (no debug assertions), and no manifest turns it on for another crate,
# by default or through a dependency (it is only ever enabled by hand, with --features, for the crash tests).
set -uo pipefail
cd "$(dirname "$0")/../.."
out="$(python3 - <<'PY'
import re, subprocess
fail = []
lib = open("crates/ledger/src/lib.rs", encoding="utf-8").read()
if not re.search(r'#\[cfg\(all\(feature = "faults", not\(debug_assertions\)\)\)\]\s*compile_error!', lib):
    fail.append("crates/ledger/src/lib.rs: no compile_error! for the faults feature in a build without debug assertions")
own = {"crates/ledger/Cargo.toml": r'^faults = \[\]$', "crates/nodecore/Cargo.toml": r'^faults = \["entropa-ledger/faults"\]$'}
for m, want in own.items():
    if not re.search(want, open(m, encoding="utf-8").read(), re.M):
        fail.append(f"{m}: the faults feature is missing or not exactly {want}")
for m in subprocess.run(["git", "ls-files", "Cargo.toml", "*/Cargo.toml"], capture_output=True, text=True).stdout.split():
    for n, line in enumerate(open(m, encoding="utf-8").read().splitlines(), 1):
        if "faults" not in line or line.lstrip().startswith("#"):
            continue
        if m in own and re.match(own[m], line):
            continue
        fail.append(f"{m}:{n}: names the faults feature: {line.strip()}")
for f in fail:
    print("FAIL " + f)
PY
)"
if [ -n "$out" ]; then
  printf '%s\n' "$out"
  exit 1
fi
echo "ok   the faults test feature cannot be built into a release build and no manifest turns it on"
