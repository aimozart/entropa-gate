#!/usr/bin/env bash
# Guard: the crates offered for publishing are ready for crates.io. publish.yml runs only by hand and offers only crates
# that are not marked publish = false; each of them has a path dependency only on another of them and with its version
# (entropa-egress and entropa-winsec have none), carries its metadata, README and LICENSE and ships only the allowed paths, and `cargo package` succeeds for all in one call
# (alone, a crate finds only what is on crates.io already).
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
python3 - <<'EOF'
import os, re, subprocess, sys, tomllib

CRATES = {"entropa-winsec": ("winsec", ("src/", "tests/")), "entropa-core": ("core", ("src/", "tests/", "examples/")),
          "entropa-egress": ("egress", ("src/", "vocab/")), "entropa-witness": ("witness", ("src/",)),
          "entropa-approvals": ("approvals", ("src/",))}
ALONE = {"entropa-egress", "entropa-winsec"}  # these two have no path dependency at all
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

def closed_deps(t, offered_crates, version):
    """Path dependencies that would not resolve from crates.io: not one of the offered crates, or without its version."""
    found = {n: v for d in dep_tables(t) for n, v in d.items()}
    return [n for n in path_deps(t) if n not in offered_crates or found[n].get("version") != version]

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
probe_deps = {"dependencies": {"a": {"path": "../a", "version": "1.0.0"}, "b": {"path": "../b", "version": "0.9.0"},
                               "c": {"path": "../c"}, "d": {"path": "../d", "version": "1.0.0"}}}
check(closed_deps(probe_deps, {"a", "b", "c"}, "1.0.0") == ["b", "c", "d"],
      "self-test: a path dependency with another version, with none, or on a crate that is not offered is found")
check(stray(["src/a.rs", "eval_dev/x.jsonl"], ("src/",)) == ["eval_dev/x.jsonl"], "self-test: a file outside the allowed paths is found")

# what the five packages would ship: no machine paths, mail addresses, deployment forms, pointers to documents the
# repository does not hold, or private names. The names are kept as SHA-256 of the lower-case word, so this file does not
# spell them out (a short name can still be found by guessing it; the hash only keeps it off the page).
import hashlib
PRIVATE = {
    "21dc7ed225f7447f8b9012d011225376ac6dc581a35cbd00e1820e8db9037736",
    "22830e31fa7eab7e62237e1b95a3fb7ada7f01915815580a35e5ffba4abe5c8e",
    "4fb5d1aa57dc9b88b7e1aac084e906d692a1341495530b2280a4cd191a6e58b0",
    "53ddafee31895d3f881928b0f32b7ce540bae7932dcbf0eb610ec068892856f2",
    "6830ae2854afffd179e90799ceeb6cc821c8afcc5bf2c9ac70142487fce4926b",
    "7ef3056f77c71073d4bb896d8d62268cf260f1f4d1d265021b27e34a151e0a43",
    "cf143b354f08f1cadf4d2dce1636caf8f08d702a32c3b5034b17e6f21ae07695",
    "ec50c7d9244a11bb7153b024a382c13f1465cff12d86e4e3c988c561cd9f2244",
}
FORMS = {"machine path": r"/home/[a-z0-9_]|/mnt/[a-z]/|[A-Z]:\\\\Users",
         "mail address": r"[A-Za-z0-9._%+-]+@(?!example\.)[A-Za-z0-9-]+\.[A-Za-z]{2,}",
         "deployment form": r"run\.googleapis|resource\.labels\.|--project=|\bprojects/[a-z][a-z0-9-]{4,}/|\.run\.app\b|\blive chain\b",
         "eval program": r"^src/bin/"}
tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True).stdout.split()

def held(ref):
    ref = ref.rstrip("./-")
    return any(t == ref or t.startswith(ref + "/") or t.startswith(ref + "-") or t.startswith(ref + ".") for t in tracked)

def private_in(text, private):
    found = [what for what, rx in FORMS.items() if what != "eval program" and re.search(rx, text)]
    found += ["a document the repository does not hold: " + r for r in re.findall(r"\bdocs/[A-Za-z0-9_./-]+", text) if not held(r)]
    words = {w.strip("-") for w in re.findall(r"[a-z0-9-]+", text.lower())}
    if any(hashlib.sha256(w.encode()).hexdigest() in private for w in words):
        found.append("a private name")
    return found

probe = {hashlib.sha256(b"zzprivate").hexdigest()}
check(private_in("see /home/x/y and me@host.org", probe) == ["machine path", "mail address"], "self-test: a path and an address are found")
check(private_in("ran by ZZprivate.", probe) == ["a private name"], "self-test: a private name is found by its hash")
check(private_in("see docs/nowhere/NOTE.md", probe) != [] and private_in("see docs/public/RESULTS.md.", probe) == [], "self-test: a pointer to a missing document is found")
for d in ("winsec", "core", "egress", "witness", "approvals"):
    r = subprocess.run(["cargo", "package", "-p", "entropa-" + d, "--list", "--locked", "--allow-dirty"], capture_output=True, text=True)
    bad = []
    for rel in r.stdout.split():
        path = os.path.join("crates", d, rel)
        if re.search(FORMS["eval program"], rel):
            bad.append(rel + ": a program that is not for the package")
        # the word lists are a dictionary: every short name is in one
        elif os.path.isfile(path) and not rel.startswith("vocab/"):
            bad += [f"{rel}: {what}" for what in private_in(open(path, errors="replace").read(), PRIVATE)]
    check(r.returncode == 0 and not bad, f"entropa-{d} ships nothing private: {bad[:8]}")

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
version = toml("Cargo.toml")["workspace"]["package"]["version"]
for name, (d, allowed) in CRATES.items():
    base = os.path.join("crates", d)
    t = manifests[name]
    p = t["package"]
    check(p.get("publish") is not False, f"{name} is not marked publish = false")
    if name in ALONE:
        check(not path_deps(t), f"{name} has no path dependency: {path_deps(t)}")
    check(not closed_deps(t, CRATES, version), f"{name} depends by path only on offered crates, as {version}: {closed_deps(t, CRATES, version)}")
    for k in ("description", "license", "readme", "repository", "documentation", "keywords", "categories", "include"):
        check(k in p, f"{name} has {k}")
    check(len(p.get("keywords", [])) <= 5, f"{name} has at most 5 keywords")
    lic = os.path.join(base, "LICENSE")
    check(os.path.isfile(lic) and open(lic, "rb").read() == root_license, f"{name} carries the root LICENSE")
    check(os.path.isfile(os.path.join(base, "README.md")), f"{name} has a README.md")
    r = subprocess.run(["cargo", "package", "-p", name, "--list", "--locked", "--allow-dirty"], capture_output=True, text=True)
    check(r.returncode == 0 and not stray(r.stdout.split(), allowed), f"{name} ships only allowed paths: {stray(r.stdout.split(), allowed)[:5]}")
r = subprocess.run(["cargo", "package", "--locked", "--allow-dirty", *[a for n in CRATES for a in ("-p", n)]], capture_output=True, text=True)
check(r.returncode == 0, "cargo package succeeds for the offered crates together" + ("" if r.returncode == 0 else ": " + r.stderr[-400:]))

# one licence for the crates that go to crates.io (the five offered, and entropa-kms, which release-publish.sh publishes): the manifest, the LICENSE file beside it and what the package holds
FIVE = {"entropa-winsec": "winsec", "entropa-core": "core", "entropa-egress": "egress", "entropa-witness": "witness",
        "entropa-approvals": "approvals", "entropa-kms": "kms"}

def licence_ok(declared, text, listed):
    return declared == "Apache-2.0" and text == root_license and "LICENSE" in listed and "LICENSE-MIT" not in listed

check(not licence_ok("MIT", root_license, ["LICENSE"]), "self-test: another licence in the manifest is refused")
check(not licence_ok("Apache-2.0", b"MIT License", ["LICENSE"]), "self-test: another licence text is refused")
check(not licence_ok("Apache-2.0", root_license, ["LICENSE", "LICENSE-MIT"]), "self-test: a second licence file in the package is refused")
for name, d in FIVE.items():
    p = manifests[name]["package"]
    declared = p.get("license")
    if isinstance(declared, dict) and declared.get("workspace"):
        declared = toml("Cargo.toml")["workspace"]["package"].get("license")
    lic = os.path.join("crates", d, "LICENSE")
    text = open(lic, "rb").read() if os.path.isfile(lic) else b""
    r = subprocess.run(["cargo", "package", "-p", name, "--list", "--locked", "--offline", "--allow-dirty"], capture_output=True, text=True)
    listed = r.stdout.split()
    check(r.returncode == 0 and licence_ok(declared, text, listed),
          f"{name} is Apache-2.0 in its manifest, carries that text and ships no other licence file (manifest: {declared})")

print(f"RESULT: {len(fails)} failed")
sys.exit(1 if fails else 0)
EOF
