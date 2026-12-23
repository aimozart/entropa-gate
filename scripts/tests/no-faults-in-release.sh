#!/usr/bin/env bash
# The `faults` test feature aborts the process at named points of the ledger write path. It must never reach a shipped build:
# the ledger refuses to compile with it in a release build (no debug assertions), and no manifest turns it on for another crate,
# by default or through a dependency (it is only ever enabled by hand, with --features, for the crash tests).
# The `sync-seam` test feature records the ledger's directory and data syncs for durability tests. The same holds for it, except
# that tiers, platinum and gate may turn it on for their own tests: only in their [dev-dependencies] entry for entropa-ledger.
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
if not re.search(r'#\[cfg\(all\(feature = "sync-seam", not\(debug_assertions\)\)\)\]\s*compile_error!', lib):
    fail.append("crates/ledger/src/lib.rs: no compile_error! for the sync-seam feature in a build without debug assertions")
if not re.search(r'^sync-seam = \[\]$', open("crates/ledger/Cargo.toml", encoding="utf-8").read(), re.M):
    fail.append("crates/ledger/Cargo.toml: the sync-seam feature is missing or not exactly sync-seam = []")
seam_users = {"crates/tiers/Cargo.toml", "crates/platinum/Cargo.toml", "crates/gate/Cargo.toml"}
dev_line = re.compile(r'^entropa-ledger\s*=\s*\{[^}]*features\s*=\s*\[[^\]]*"sync-seam"[^\]]*\][^}]*\}\s*$')
for m in subprocess.run(["git", "ls-files", "Cargo.toml", "*/Cargo.toml"], capture_output=True, text=True).stdout.split():
    table = ""
    for n, line in enumerate(open(m, encoding="utf-8").read().splitlines(), 1):
        t = line.strip()
        if t.startswith("["):
            table = t
        if "sync-seam" not in line or t.startswith("#"):
            continue
        if m == "crates/ledger/Cargo.toml" and t == "sync-seam = []" and table == "[features]":
            continue
        if m in seam_users and table == "[dev-dependencies]" and dev_line.match(t):
            continue
        fail.append(f"{m}:{n}: names the sync-seam feature outside the one allowed place: {t}")
for f in fail:
    print("FAIL " + f)
PY
)"
if [ -n "$out" ]; then
  printf '%s\n' "$out"
  exit 1
fi
echo "ok   the faults and sync-seam test features cannot be built into a release build; only the allowed test manifests turn sync-seam on"
