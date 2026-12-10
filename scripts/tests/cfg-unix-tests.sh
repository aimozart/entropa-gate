#!/usr/bin/env bash
# Windows build: every Unix-only call in TEST code (crates/*/tests) sits behind cfg(unix): directly behind a #[cfg(unix)] line, or
# inside a function marked #[cfg(unix)]. A whole test file may be Unix-only (#![cfg(unix)] at the top) only if it is named below
# with its reason, so no test is dropped off Unix without being listed. Product code is checked by cfg-unix.sh.
set -uo pipefail
cd "$(dirname "$0")/../.."
out="$(python3 - <<'PY'
import re, subprocess
# file -> reason; every entry is a whole test file that only makes sense on Unix
UNIX_ONLY_FILES = {}
# a spawn of a Unix program (sleep, kill) is a Unix-only call too: Windows has neither
PAT = re.compile(r"std::os::unix|\.mode\((0o|if )|from_mode\(|set_mode\(|\.permissions\(\)\.mode\(\)|\.process_group\(|Command::new\(\"(sleep|kill)\"\)")
files = subprocess.run(["git", "ls-files", "crates/*/tests/*.rs", "crates/*/tests/**/*.rs"], capture_output=True, text=True).stdout.split()
bad = []
for f in files:
    text = open(f).read()
    lines = text.split("\n")
    file_unix = any(l.strip() == "#![cfg(unix)]" for l in lines[:20])
    if file_unix and f not in UNIX_ONLY_FILES:
        bad.append(f"{f}: whole file is #![cfg(unix)] but not listed with a reason")
        continue
    if file_unix:
        continue
    for i, l in enumerate(lines):
        if not PAT.search(l) or l.strip().startswith("//"):
            continue
        if any(lines[j].strip() == "#[cfg(unix)]" for j in range(max(0, i - 3), i)):
            continue
        fn, j = None, i
        while j >= 0:
            m = re.match(r"^(\s*)(pub(\([^)]*\))?\s+)?(async\s+)?fn\s+(\w+)", lines[j])
            if m:
                fn = m.group(5)
                break
            j -= 1
        attrs, k = [], j - 1
        while k >= 0 and (lines[k].strip().startswith("#[") or lines[k].strip().startswith("///")):
            attrs.append(lines[k].strip()); k -= 1
        if fn and "#[cfg(unix)]" in attrs:
            continue
        bad.append(f"{f}:{i+1} ({fn or 'top level'}): {l.strip()[:80]}")
for b in bad: print(b)
PY
)"
if [ -z "$out" ]; then echo "ok   every Unix-only call in crates/*/tests is behind cfg(unix)"; exit 0; fi
echo "$out" | sed 's/^/FAIL not behind cfg(unix): /'
echo "FAIL $(echo "$out" | wc -l) lines in $(echo "$out" | cut -d: -f1 | sort -u | wc -l) files"
exit 1
