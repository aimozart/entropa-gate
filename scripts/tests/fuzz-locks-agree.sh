#!/usr/bin/env bash
# Every fuzz crate's own Cargo.lock agrees with the workspace Cargo.lock, so a fuzz build tests the dependency versions the
# product ships with:
#  1. every registry crate a fuzz lock pins that the workspace lock also pins is at a version the workspace lock pins;
#  2. the fuzz lock is current for the crate's internal (path) dependencies: each internal crate in it lists every internal
#     crate its Cargo.toml depends on (a stale lock is rewritten by cargo on build, and then resolves versions of its own).
set -uo pipefail
cd "$(dirname "$0")/../.."
python3 - <<'EOF'
import glob, os, re, sys, tomllib

def packages(path):
    with open(path, "rb") as f:
        return tomllib.load(f).get("package", [])

def versions(pkgs):
    d = {}
    for p in pkgs:
        if str(p.get("source", "")).startswith("registry+"):
            d.setdefault(p["name"], set()).add(p["version"])
    return d

ws = versions(packages("Cargo.lock"))
manifests = {}
for m in glob.glob("crates/*/Cargo.toml"):
    with open(m, "rb") as f:
        t = tomllib.load(f)
    if "package" in t:
        manifests[t["package"]["name"]] = t

def internal_deps(t):
    tables = [t.get("dependencies", {})]
    tables += [v.get("dependencies", {}) for v in t.get("target", {}).values()]
    out = set()
    for tab in tables:
        for key, spec in tab.items():
            if isinstance(spec, dict) and "path" in spec and not spec.get("optional", False):
                out.add(spec.get("package", key))
    return out

bad = []
locks = sorted(glob.glob("crates/*/fuzz/Cargo.lock"))
if not locks:
    bad.append("no fuzz locks found")
for lock in locks:
    pkgs = packages(lock)
    for name, vs in sorted(versions(pkgs).items()):
        if name in ws and not vs <= ws[name]:
            bad.append(f"{lock}: {name} {', '.join(sorted(vs - ws[name]))} (workspace: {', '.join(sorted(ws[name]))})")
    listed = {p["name"]: {d.split()[0] for d in p.get("dependencies", [])} for p in pkgs if "source" not in p}
    for name, deps in sorted(listed.items()):
        if name in manifests:
            for need in sorted(internal_deps(manifests[name]) - deps):
                bad.append(f"{lock}: {name} does not list its dependency {need} (stale lock)")
if bad:
    print("FAIL fuzz-locks-agree:")
    for b in bad:
        print("  " + b)
    sys.exit(1)
print(f"ok fuzz-locks-agree ({len(locks)} fuzz locks)")
EOF
