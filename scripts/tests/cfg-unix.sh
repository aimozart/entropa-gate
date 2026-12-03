#!/usr/bin/env bash
# Windows build plan step 4: every Unix-only call in product code (crates/*/src) sits behind cfg(unix): inside a function marked
# #[cfg(unix)], or directly behind a #[cfg(unix)] line. Named, expected exceptions: key generation, which waits for a separate decision
# (a cross-platform random source and owner-only key files): gate keys::init and platinum write_new_key.
set -uo pipefail
cd "$(dirname "$0")/../.."
out="$(python3 - <<'PY'
import re, subprocess
EXCEPT = {("crates/gate/src/keys.rs", "init"), ("crates/platinum/src/lib.rs", "write_new_key")}
PAT = re.compile(r"std::os::unix|\.mode\((0o|if )|from_mode\(|\.permissions\(\)\.mode\(\)|\.process_group\(")
files = subprocess.run(["git", "ls-files", "crates/*/src/*.rs", "crates/*/src/**/*.rs"], capture_output=True, text=True).stdout.split()
bad, excepted = [], []
for f in files:
    lines = open(f).read().split("\n")
    for i, l in enumerate(lines):
        if not PAT.search(l) or l.strip().startswith("//"):
            continue
        # directly behind a #[cfg(unix)] line (the statement or the item it belongs to starts within 3 lines above)
        if any(lines[j].strip() == "#[cfg(unix)]" for j in range(max(0, i - 3), i)):
            continue
        # inside a function: find the enclosing fn and its attributes
        fn, j = None, i
        while j >= 0:
            m = re.match(r"^(\s*)(pub(\([^)]*\))?\s+)?fn\s+(\w+)", lines[j])
            if m:
                fn = m.group(4)
                break
            j -= 1
        attrs = []
        k = j - 1
        while k >= 0 and (lines[k].strip().startswith("#[") or lines[k].strip().startswith("///")):
            attrs.append(lines[k].strip()); k -= 1
        if fn and "#[cfg(unix)]" in attrs:
            continue
        if (f, fn) in EXCEPT:
            excepted.append(f"{f}:{i+1} ({fn})")
            continue
        bad.append(f"{f}:{i+1} ({fn or 'top level'}): {l.strip()[:80]}")
for b in bad: print("BAD " + b)
for e in excepted: print("EXC " + e)
PY
)"
fail=0
while read -r kind rest; do
  [ -z "$kind" ] && continue
  case "$kind" in BAD) echo "FAIL not behind cfg(unix): $rest"; fail=1;; EXC) echo "ok   expected exception (key generation): $rest";; esac
done <<< "$out"
[ $fail = 0 ] && echo "ok   every other Unix-only call in crates/*/src is behind cfg(unix)"
exit $fail
