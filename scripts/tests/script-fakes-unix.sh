#!/usr/bin/env bash
# Some tests stand in for a program with a small script that starts with a #! line (#!/bin/sh, #!/usr/bin/env python3) and run it.
# That is a Unix mechanism: Windows does not run a file by its #! line. A test that names a checked-in file of its crate that starts
# with #! (a sample script, by its file name in a string) counts the same as one that writes a script. So in the crates of the Windows and macOS slice (the list in
# scripts/tests/ci-platforms.sh), every test that writes such a script, directly or through a helper or a constant in the same file,
# must say so: #[cfg(unix)] with a "// Unix only: <reason>" line directly above it, or "// Runs off Unix: <reason>" if it never runs it.
# A helper in a shared test module (tests/common/...) that writes such a script counts for every test file of that crate that calls it.
set -uo pipefail
cd "$(dirname "$0")/../.."
slice="$(sed -nE 's/^\s+for c in (entropa-winsec [^;]*); do$/\1/p' scripts/tests/ci-platforms.sh | head -1)"
[ -n "$slice" ] || { echo "FAIL cannot read the slice list from scripts/tests/ci-platforms.sh"; exit 1; }
out="$(SLICE="$slice" python3 - <<'PY'
import os, re, subprocess, glob
names = {}
for t in glob.glob("crates/*/Cargo.toml"):
    m = re.search(r'^name\s*=\s*"([^"]+)"', open(t).read(), re.M)
    if m: names[m.group(1)] = os.path.dirname(t)
dirs = []
for c in os.environ["SLICE"].split():
    if c not in names: print(f"slice crate {c} has no crates/*/Cargo.toml"); continue
    dirs.append(names[c])
FN = re.compile(r"^(pub(\([^)]*\))?\s+)?fn\s+(\w+)")
CONST = re.compile(r"^(pub\s+)?(const|static)\s+(\w+)")
bad = []
def parse(f):
    lines = open(f).read().split("\n")
    items, cur = {}, None
    for i, l in enumerate(lines):
        m, c = FN.match(l), CONST.match(l)
        if m: cur = ("fn", m.group(3)); items[cur] = [i, []]
        elif c: cur = ("const", c.group(3)); items[cur] = [i, []]
        if cur: items[cur][1].append(l)
    body = {k: re.sub(r"^\s*//.*$", "", "\n".join(b), flags=re.M) for k, (s, b) in items.items()}
    return lines, items, body
def spread(body, keyed):
    changed = True
    while changed:
        changed = False
        for (kind, n), b in body.items():
            if kind == "fn" and n not in keyed and any(re.search(r"\b" + re.escape(k) + r"\b", b) for k in keyed if k != n):
                keyed.add(n); changed = True
    return keyed
for d in dirs:
    files = subprocess.run(["git", "ls-files", f"{d}/tests/*.rs", f"{d}/tests/**/*.rs"], capture_output=True, text=True).stdout.split()
    scripts = set()
    for t in subprocess.run(["git", "ls-files", d], capture_output=True, text=True).stdout.split():
        if not t.endswith(".rs"):
            try:
                if open(t, "rb").read(2) == b"#!": scripts.add(os.path.basename(t))
            except OSError: pass
    named = re.compile('"(' + "|".join(re.escape(x) for x in sorted(scripts)) + ')"') if scripts else None
    def fake(b): return "#!/" in b or (named is not None and named.search(b) is not None)
    shared = set()
    for f in files:
        if "/tests/common/" in f:
            _, _, body = parse(f)
            shared |= spread(body, {k[1] for k, b in body.items() if fake(b)})
    for f in files:
        lines = open(f).read().split("\n")
        items, cur = {}, None
        for i, l in enumerate(lines):
            m, c = FN.match(l), CONST.match(l)
            if m: cur = ("fn", m.group(3)); items[cur] = [i, []]
            elif c: cur = ("const", c.group(3)); items[cur] = [i, []]
            if cur: items[cur][1].append(l)
        body = {k: re.sub(r"^\s*//.*$", "", "\n".join(b), flags=re.M) for k, (s, b) in items.items()}
        keyed = spread(body, {k[1] for k, b in body.items() if fake(b)} | shared)
        for (kind, n), (start, _) in items.items():
            if kind != "fn" or n not in keyed: continue
            attrs, k = [], start - 1
            while k >= 0 and (lines[k].strip().startswith("#[") or lines[k].strip().startswith("//")):
                attrs.append(lines[k].strip()); k -= 1
            if "#[test]" not in attrs: continue
            unix = "#[cfg(unix)]" in attrs and any(a.startswith("// Unix only:") and len(a) > 16 for a in attrs)
            exempt = any(a.startswith("// Runs off Unix:") and len(a) > 20 for a in attrs)
            if not (unix or exempt):
                bad.append(f"{f}:{start+1} {n}")
for b in bad: print(b)
PY
)"
if [ -z "$out" ]; then echo "ok   every slice test that runs a #! script fake is marked Unix only (or runs off Unix, with its reason)"; exit 0; fi
echo "$out" | sed 's/^/FAIL runs a #! script fake but is not marked: /'
echo "FAIL $(echo "$out" | wc -l) tests"
exit 1
