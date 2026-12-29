#!/usr/bin/env bash
# Guard: entropa-witness and entropa-approvals carry what crates.io needs and are not marked publish = false. They are not
# offered by publish.yml (the first upload of a crate is by hand). Neither packages alone before its dependencies are on
# crates.io, so `cargo package` is run once for them together with the crates they need, in one call.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
python3 - <<'PY'
import os, subprocess, sys, tomllib

CRATES = {"entropa-witness": "witness", "entropa-approvals": "approvals"}
ALWAYS = {".cargo_vcs_info.json", "Cargo.lock", "Cargo.toml", "Cargo.toml.orig", "README.md", "LICENSE"}

def toml(path):
    with open(path, "rb") as f:
        return tomllib.load(f)

fails = []
def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)

def unversioned(t):
    scopes = [t] + list(t.get("target", {}).values())
    return sorted(n for s in scopes for k in ("dependencies", "build-dependencies") for n, v in s.get(k, {}).items()
                  if isinstance(v, dict) and "path" in v and "version" not in v)

def stray(listed):
    return sorted(p for p in listed if p not in ALWAYS and not p.startswith("src/"))

# the checks themselves must be able to fail
check(unversioned({"dependencies": {"x": {"path": "../x"}}}) == ["x"], "self-test: a path dependency without a version is found")
check(stray(["src/a.rs", "tests/a.rs"]) == ["tests/a.rs"], "self-test: a file outside src/ is found")

root_license = open("LICENSE", "rb").read()
for name, d in CRATES.items():
    base = os.path.join("crates", d)
    t = toml(os.path.join(base, "Cargo.toml"))
    p = t["package"]
    check(p.get("publish") is not False, f"{name} is not marked publish = false")
    for k in ("description", "license", "readme", "repository", "documentation", "keywords", "categories", "include"):
        check(k in p, f"{name} has {k}")
    check(len(p.get("keywords", [])) <= 5, f"{name} has at most 5 keywords")
    check("docs/" not in p.get("description", ""), f"{name}: the description cites no file the package does not hold")
    check(not unversioned(t), f"{name}: every path dependency names a version: {unversioned(t)}")
    lic = os.path.join(base, "LICENSE")
    check(os.path.isfile(lic) and open(lic, "rb").read() == root_license, f"{name} carries the root LICENSE")
    check(os.path.isfile(os.path.join(base, "README.md")), f"{name} has a README.md")
    lib = open(os.path.join(base, "src", "lib.rs")).read()
    check('include_str!("../README.md")' in lib, f"{name} compiles the README example as a doctest")
    r = subprocess.run(["cargo", "package", "-p", name, "--list", "--locked", "--offline", "--allow-dirty"], capture_output=True, text=True)
    check(r.returncode == 0 and not stray(r.stdout.split()), f"{name} ships only src and its front files: {stray(r.stdout.split())[:5]}")

together = ["entropa-winsec", "entropa-core", "entropa-egress", *CRATES]
r = subprocess.run(["cargo", "package", "--locked", "--allow-dirty", *[a for n in together for a in ("-p", n)]], capture_output=True, text=True)
check(r.returncode == 0, "cargo package succeeds for the five crates together" + ("" if r.returncode == 0 else ": " + r.stderr[-400:]))

print(f"RESULT: {len(fails)} failed")
sys.exit(1 if fails else 0)
PY
