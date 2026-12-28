#!/usr/bin/env bash
# Guard: the crates offered for publishing are ready for crates.io. publish.yml runs only by hand and offers only crates
# that are not marked publish = false; entropa-egress and entropa-winsec have no path dependency, carry their metadata,
# README and LICENSE, and `cargo package` succeeds for each and ships only the allowed paths.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
python3 - <<'EOF'
import os, re, subprocess, sys, tomllib

CRATES = {"entropa-egress": ("egress", ("src/", "vocab/")), "entropa-winsec": ("winsec", ("src/", "tests/"))}
ALWAYS = {".cargo_vcs_info.json", "Cargo.lock", "Cargo.toml", "Cargo.toml.orig", "README.md", "LICENSE"}

def toml(path):
    with open(path, "rb") as f:
        return tomllib.load(f)

def dep_tables(t):
    for scope in [t] + list(t.get("target", {}).values()):
        for k in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield scope.get(k, {})

def path_deps(t):
    return sorted(n for d in dep_tables(t) for n, v in d.items() if isinstance(v, dict) and ("path" in v or v.get("workspace")
                  and "path" in toml("Cargo.toml")["workspace"].get("dependencies", {}).get(n, {})))

def offered(workflow):
    m = re.search(r"^\s+options:\s*\n((?:\s+- .*\n)+)", workflow, re.M)
    return re.findall(r"- (\S+)", m.group(1)) if m else []

def triggers(workflow):
    m = re.search(r"^on:\s*\n((?:[ \t]+.*\n|\n)+)", workflow, re.M)
    return re.findall(r"^  (\w+):", m.group(1), re.M) if m else []

def refused(choices, manifests):
    return sorted(c for c in choices if c not in manifests or manifests[c].get("package", {}).get("publish") is False)

def stray(listed, allowed):
    return sorted(p for p in listed if p not in ALWAYS and not p.startswith(allowed))

manifests = {}
for d in sorted(os.listdir("crates")):
    m = os.path.join("crates", d, "Cargo.toml")
    if os.path.isfile(m):
        t = toml(m)
        if "package" in t:
            manifests[t["package"]["name"]] = t

fails = []
def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)

# the checks themselves must be able to fail
closed = next(n for n, t in manifests.items() if t["package"].get("publish") is False and n not in CRATES)
check(refused([closed], manifests) == [closed], "self-test: a publish = false crate offered for publishing is refused")
check(path_deps({"dev-dependencies": {"x": {"path": "../x"}}}) == ["x"], "self-test: a path dev-dependency is found")
check(path_deps({"target": {"cfg(windows)": {"dependencies": {"y": {"path": "../y"}}}}}) == ["y"], "self-test: a path target dependency is found")
check(stray(["src/a.rs", "eval_dev/x.jsonl"], ("src/",)) == ["eval_dev/x.jsonl"], "self-test: a file outside the allowed paths is found")

w = ".github/workflows/publish.yml"
if os.path.isfile(w):
    text = open(w).read()
    check(triggers(text) == ["workflow_dispatch"], "publish.yml is started by hand only")
    choices = offered(text)
    check(sorted(choices) == sorted(CRATES), f"publish.yml offers exactly {sorted(CRATES)}: {choices}")
    check(not refused(choices, manifests), f"publish.yml offers no publish = false crate: {refused(choices, manifests)}")
else:
    check(False, f"{w} exists")

root_license = open("LICENSE", "rb").read()
for name, (d, allowed) in CRATES.items():
    base = os.path.join("crates", d)
    t = manifests[name]
    p = t["package"]
    check(p.get("publish") is not False, f"{name} is not marked publish = false")
    check(not path_deps(t), f"{name} has no path dependency: {path_deps(t)}")
    for k in ("description", "license", "readme", "repository", "documentation", "keywords", "categories", "include"):
        check(k in p, f"{name} has {k}")
    check(len(p.get("keywords", [])) <= 5, f"{name} has at most 5 keywords")
    lic = os.path.join(base, "LICENSE")
    check(os.path.isfile(lic) and open(lic, "rb").read() == root_license, f"{name} carries the root LICENSE")
    check(os.path.isfile(os.path.join(base, "README.md")), f"{name} has a README.md")
    r = subprocess.run(["cargo", "package", "-p", name, "--list", "--locked", "--allow-dirty"], capture_output=True, text=True)
    check(r.returncode == 0 and not stray(r.stdout.split(), allowed), f"{name} ships only allowed paths: {stray(r.stdout.split(), allowed)[:5]}")
    r = subprocess.run(["cargo", "package", "-p", name, "--locked", "--allow-dirty"], capture_output=True, text=True)
    check(r.returncode == 0, f"cargo package succeeds for {name}" + ("" if r.returncode == 0 else ": " + r.stderr[-400:]))

print(f"RESULT: {len(fails)} failed")
sys.exit(1 if fails else 0)
EOF
