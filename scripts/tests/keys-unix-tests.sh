#!/usr/bin/env bash
# Windows prep: key files are refused on every platform other than Unix (no owner-only access check there yet), so a test that makes
# or loads a key cannot pass off Unix. Every test in crates/gate/tests that does (an `init` call on the command line or in the
# library, or any use of the key file `platinum.key`, directly or through a helper in the same file) must say so:
#   either  #[cfg(unix)]  with a  // Unix only: <reason>  line directly above it,
#   or      // Runs off Unix: <reason>  directly above #[test] (for example a usage error that is refused before any key is touched).
# A file that is #![cfg(unix)] or #![cfg(feature = ...)] as a whole is skipped only if listed in WHOLE_FILE with its reason.
set -uo pipefail
cd "$(dirname "$0")/../.."
out="$(python3 - <<'PY'
import re, subprocess
WHOLE_FILE = {"crates/gate/tests/plant.rs": "built only with the plant feature, which the platform jobs do not enable"}
MARK = re.compile(r'"init"|\bkeys::init\(|\bplatinum::init\(|platinum\.key')
FN = re.compile(r"^(\s*)(pub(\([^)]*\))?\s+)?fn\s+(\w+)")
files = subprocess.run(["git", "ls-files", "crates/gate/tests/*.rs"], capture_output=True, text=True).stdout.split()
bad = []
for f in files:
    if f in WHOLE_FILE:
        continue
    lines = open(f).read().split("\n")
    # split into functions: name -> (start line, body lines)
    fns, cur = {}, None
    for i, l in enumerate(lines):
        m = FN.match(l)
        if m and not m.group(1):  # top-level fn only
            cur = m.group(4); fns[cur] = [i, []]
        if cur:
            fns[cur][1].append(l)
    body = {n: "\n".join(b) for n, (s, b) in fns.items()}
    keyed = {n for n, b in body.items() if MARK.search(re.sub(r"//.*", "", b))}
    changed = True
    while changed:
        changed = False
        for n, b in body.items():
            if n not in keyed and any(re.search(r"\b" + re.escape(k) + r"\(", b) for k in keyed if k != n):
                keyed.add(n); changed = True
    for n, (start, _) in fns.items():
        attrs, k = [], start - 1
        while k >= 0 and (lines[k].strip().startswith("#[") or lines[k].strip().startswith("//")):
            attrs.append(lines[k].strip()); k -= 1
        if "#[test]" not in attrs or n not in keyed:
            continue
        unix = "#[cfg(unix)]" in attrs and any(a.startswith("// Unix only:") and len(a) > 16 for a in attrs)
        exempt = any(a.startswith("// Runs off Unix:") and len(a) > 20 for a in attrs)
        if not (unix or exempt):
            bad.append(f"{f}:{start+1} {n}")
for b in bad: print(b)
PY
)"
if [ -z "$out" ]; then echo "ok   every gate test that makes or loads a key is marked Unix only (or runs off Unix, with its reason)"; exit 0; fi
echo "$out" | sed 's/^/FAIL makes or loads a key but is not marked: /'
echo "FAIL $(echo "$out" | wc -l) tests"
exit 1
