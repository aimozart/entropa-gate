#!/usr/bin/env bash
# Windows prep: key files are refused on every platform other than Unix (no owner-only access check there yet), so a test that makes
# or loads a key cannot pass off Unix. Every test in crates/gate/tests, crates/platinum/tests and crates/release/tests that does (an `init` call on the command line or in the
# library, or any use of the key file `platinum.key`, directly or through a helper in the same file) must say so:
#   either  #[cfg(unix)]  with a  // Unix only: <reason>  line directly above it,
#   or      // Runs off Unix: <reason>  directly above #[test] (for example a usage error that is refused before any key is touched).
# In crates/platinum/tests a direct init(...) call and the key files decisions.key and evidence.key count too, and every test file
# there with a Unix-only key test also has a #[cfg(not(unix))] test that runs off Unix and checks that init refuses and leaves no key.
# In crates/release/tests a "keygen" call counts, and the same off-Unix refusal test is required per file (keygen refuses there).
# In crates/check/tests the key file platinum.key, release's load_key, the "--key" flag and a pre-registration make(...) count (each loads a key file), and the same off-Unix
# refusal test is required once, in crates/check/tests/cli.rs: the anchor binary run off Unix with --anchor-ledger is refused and
# writes no ledger.
# In crates/mockview/tests a call of the platinum export (export_evidence) counts: it loads the node's key file. (A key file only
# written into a directory to prove it never reaches the output, or the bare words "platinum.key" in a list of banned strings, do
# not count: nothing loads them.)
# A file that is #![cfg(unix)] or #![cfg(feature = ...)] as a whole is skipped only if listed in WHOLE_FILE with its reason.
set -uo pipefail
cd "$(dirname "$0")/../.."
out="$(python3 - <<'PY'
import re, subprocess
WHOLE_FILE = {"crates/gate/tests/plant.rs": "built only with the plant feature, which the platform jobs do not enable"}
MARK = re.compile(r'"init"|\bkeys::init\(|\bplatinum::init\(|platinum\.key')
RMARK = re.compile(r'"keygen"')
PMARK = re.compile(r'"init"|(?<![.\w])init\(|\bplatinum::init\(|(platinum|decisions|evidence)\.key')
FN = re.compile(r"^(\s*)(pub(\([^)]*\))?\s+)?fn\s+(\w+)")
MMARK = re.compile(r'\bexport_evidence\(')
CMARK = re.compile(r'platinum\.key|\bload_key\(|"--key"|(?<![.\w])make\(')
files = subprocess.run(["git", "ls-files", "crates/gate/tests/*.rs", "crates/platinum/tests/*.rs", "crates/release/tests/*.rs", "crates/check/tests/*.rs", "crates/mockview/tests/*.rs"], capture_output=True, text=True).stdout.split()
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
    plat = f.startswith("crates/platinum/") or f.startswith("crates/release/") or f.startswith("crates/check/")
    mark = RMARK if f.startswith("crates/release/") else MMARK if f.startswith("crates/mockview/") else CMARK if f.startswith("crates/check/") else PMARK if plat else MARK
    keyed = {n for n, b in body.items() if mark.search(re.sub(r"//.*", "", b))}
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
    if f == "crates/check/tests/cli.rs":
        anchor_off = any("#[cfg(not(unix))]" in "\n".join(lines[max(0, s0 - 6):s0]) and "#[test]" in "\n".join(lines[max(0, s0 - 6):s0])
                         and "--anchor-ledger" in body[n] and re.search(r"exists\(\)", body[n]) for n, (s0, _) in fns.items())
        if not anchor_off:
            bad.append(f"{f}: no #[cfg(not(unix))] test checking that the anchor binary refuses the key off Unix and writes no ledger")
    if plat and not f.startswith("crates/check/") and any("#[test]" in "\n".join(lines[max(0, s0 - 6):s0]) and n in keyed and "#[cfg(unix)]" in "\n".join(lines[max(0, s0 - 6):s0]) for n, (s0, _) in fns.items()):
        refuses = any("#[cfg(not(unix))]" in "\n".join(lines[max(0, s0 - 6):s0]) and "#[test]" in "\n".join(lines[max(0, s0 - 6):s0])
                      and re.search(r"refuse", b) and re.search(r"exists\(\)", b) for n, (s0, _) in fns.items() for b in [body[n]])
        if not refuses:
            bad.append(f"{f}: has Unix-only key tests but no #[cfg(not(unix))] test checking that init or keygen refuses and leaves no key")
for b in bad: print(b)
PY
)"
if [ -z "$out" ]; then echo "ok   every gate, platinum and release test that makes or loads a key is marked Unix only (or runs off Unix, with its reason)"; exit 0; fi
echo "$out" | sed 's/^/FAIL makes or loads a key but is not marked: /'
echo "FAIL $(echo "$out" | wc -l) tests"
exit 1
