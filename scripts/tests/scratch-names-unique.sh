#!/usr/bin/env bash
# Parallel tests: a test file that names scratch from the wall clock (UNIX_EPOCH, as_nanos) also carries a per-process counter
# (an atomic fetch_add) in that name. Tests of one binary run as threads of one process, so the process id is shared, and on a
# coarse clock (Windows counts in 100 ns steps) two threads can read the same time: two tests would then share one directory and
# overwrite each other's files.
set -uo pipefail
cd "$(dirname "$0")/../.."
out="$(python3 - <<'PY'
import subprocess
files = subprocess.run(["git", "ls-files", "crates/*/tests/*.rs", "crates/*/tests/**/*.rs"], capture_output=True, text=True).stdout.split()
for f in files:
    t = open(f, encoding="utf-8").read()
    if "UNIX_EPOCH" in t and "as_nanos()" in t and "fetch_add(" not in t:
        print(f"FAIL names scratch from the clock without a per-process counter: {f}")
PY
)"
if [ -n "$out" ]; then
  printf '%s\n' "$out"
  echo "FAIL $(printf '%s\n' "$out" | wc -l) files"
  exit 1
fi
echo "ok   every test file that names scratch from the clock also counts within its process"
