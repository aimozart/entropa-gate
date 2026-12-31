#!/usr/bin/env bash
# A pull request can be merged into main only when these eight checks passed. GitHub knows them by the name of the job. A renamed job, or a
# workflow that a filter keeps from starting, leaves the check waiting for ever and blocks every merge; a job that is skipped counts as
# passed. So: every one of them is there once under its name, starts for every pull request, and cannot be skipped.
# This reads one plain form of YAML and refuses every other one at the places it looks at: the top level, `on`, `pull_request`, `jobs` and
# the keys of the eight jobs. There a line is a bare key at its depth (4, 2 or 0 spaces), once, with a plain value or lines under it.
# What stands around the steps decides what they do: a shell, an environment, a container, a machine, a trigger. It is held as a text in
# scripts/ci/required-jobs.txt, without comment lines and empty lines: all that is outside `jobs`, and the keys of the eight jobs and of the
# three parts of `check` but their steps; `check` whole. Any change there needs that file changed in the same diff, where a reader sees it:
#   scripts/tests/ci-required-jobs.sh --print > scripts/ci/required-jobs.txt
# The three workflows hold line feeds and printable ASCII only: a blank or a line end that one reader knows and another does not would let a
# line be a comment here and a command there.
# What it does not see: whether the steps of a job do anything (a step may be skipped, set something for the next one, or its failure may
# not count; only a shell of its own that is not `bash` is refused, when written in the plain form); and a job in another workflow that has the
# name of a required one, unless that is written in the plain form. It finds an oversight, not intent.
# Usage: scripts/tests/ci-required-jobs.sh [--print] [DIR]   (default: .github/workflows)
set -uo pipefail
cd "$(dirname "$0")/../.."
print=0; [ "${1:-}" != --print ] || { print=1; shift; }
python3 - "${1:-.github/workflows}" scripts/ci/required-jobs.txt "$print" <<'PY'
import pathlib, re, sys

REQUIRED = {
    "ci.yml": ["check", "package", "browser-verifier", "tools-tests", "sbom"],
    "platforms.yml": ["windows", "macos"],
    "no-process-files.yml": ["guard"],
}
# the keys a required job may have: those GitHub knows that cannot keep it from running or give its check another name. `if` and `needs`
# are looked at below. REFUSED are the other ones GitHub knows; a key on neither list is refused as well
KNOWN = {"if", "needs", "runs-on", "steps", "timeout-minutes", "env", "permissions", "defaults", "outputs", "concurrency", "container",
         "services", "environment"}
REFUSED = {"name", "strategy", "continue-on-error", "uses", "with", "secrets"}
# the jobs whose results the job `check` counts by
PARTS = {"ci.yml": ["check-lint", "check-test", "check-test-all"]}
faults = []


class NotRead(Exception):
    pass


def level(lines, indent):
    """The keys at `indent` spaces: each with its value and the lines under it. Any other line at this depth is refused."""
    out, now = {}, None
    for line in lines:
        if not line.strip() or line.lstrip(" ").startswith("#"):
            continue
        if now is not None and line.startswith(" " * (indent + 1)):
            # deeper: it belongs to the key above, which then has no value beside it
            if now[0]:
                raise NotRead(line)
            now[1].append(line)
            continue
        m = re.fullmatch(rf" {{{indent}}}([A-Za-z_][\w-]*):(?: +(\S.*))?", re.sub(r"\s#.*$", "", line).rstrip())
        # a doubled key, or a value that is no plain text: an anchor, an alias, a tag, braces, a text over several lines
        if not m or m[1] in out or re.match(r"[&*!{|>]", m[2] or ""):
            raise NotRead(line)
        now = out[m[1]] = [m[2] or "", []]
    return out


def bare(entry):
    """The lines under a key that has no value beside it."""
    if entry[0]:
        raise NotRead(entry[0])
    return entry[1]


def look(name, text):
    top = level(text.splitlines(), 0)
    here, under = top.get("on", ["", []])
    if here:
        if not re.fullmatch(r"\[[a-z_]+(, [a-z_]+)*\]", here):
            raise NotRead(here)
        events = {e: ["", []] for e in here[1:-1].split(", ")}
    else:
        events = level(under, 2)
    if "pull_request" not in events:
        faults.append(f"{name}: does not run on pull_request")
    else:
        rest, deep = events["pull_request"]
        filters = sorted(level(deep, 4)) or ([rest] if rest else [])
        if filters:
            faults.append(f"{name}: pull_request has a filter ({', '.join(filters)})")
    there = level(bare(top.get("jobs", ["", []])), 2)
    for job in REQUIRED[name]:
        if job not in there:
            faults.append(f"{name}: no job {job} in it")
            continue
        keys = level(bare(there[job]), 4)
        always = keys.get("if", [""])[0] == "always()"
        for k in keys:
            if k in REFUSED:
                faults.append(f"{name}: {job}: has a {k}")
            elif k not in KNOWN:
                faults.append(f"{name}: {job}: a key this guard does not know: {k}")
        if "if" in keys and not always:
            faults.append(f"{name}: {job}: has an if")
        if "needs" in keys and not always:
            faults.append(f"{name}: {job}: waits for other jobs without 'if: always()'")


def around(name, text):
    """Each text that is pinned, by the place it is of: the lines as they stand, without comment lines and empty ones."""
    out, job, steps = {f"{name}: what stands outside the jobs": []}, None, False
    outside = out[f"{name}: what stands outside the jobs"]
    in_jobs = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_jobs = re.match(r"jobs:", line) is not None
            job = None
        if not in_jobs or not line.startswith(" "):
            outside.append(line)
            continue
        key = re.match(r"  ([\w-]+):", line)
        if key:
            job, steps = key[1], False
            line = re.sub(r"\s+#.*$", "", line)
        if job not in REQUIRED[name] + PARTS.get(name, []):
            continue
        here = out.setdefault(f"{name}: {job}: the job", [])
        if re.match(r"    \S", line):
            steps = line.startswith("    steps:")
        shell = re.search(r"""(?:^|[\s{,-])["']?shell["']?\s*:\s*([^#,}]*)""", line)
        if steps and shell and shell[1].strip() != "bash":
            faults.append(f"{name}: {job}: a step has a shell that is not bash: {line.strip()[:80]!r}")
        if not steps or job == "check":
            here.append(line)
    return out


folder, pin_file, only_print = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3] == "1"
now = {}
for name in REQUIRED:
    path = folder / name
    if not path.is_file():
        faults.append(f"{name}: there is no such workflow")
        continue
    if path.is_symlink():
        faults.append(f"{name}: is a link")
    raw = path.read_bytes()
    for n, line in enumerate(raw.split(b"\n"), 1):
        if re.search(rb"[^ -~]", line):
            faults.append(f"{name}: line {n} holds a character that is not printable ASCII: {str(line.strip())[2:-1][:80]}")
    text = raw.decode("utf-8", "replace")
    now.update(around(name, text))
    try:
        look(name, text)
    except NotRead as line:
        faults.append(f"{name}: a form this guard does not read: {str(line).strip()[:80]!r}")
# GitHub cannot tell two jobs of one name apart: a job's key, or the name it is shown under, in any workflow (a step and its files stand
# deeper than 7 spaces)
for path in sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")]):
    for line in path.read_text(errors="replace").splitlines():
        for home, jobs in REQUIRED.items():
            for job in jobs:
                word = rf"[\"']?{re.escape(job)}[\"']?"
                key = re.match(rf" +{word}\s*:(\s|$)", line) and not (path.name == home and line.startswith(f"  {job}:"))
                if key or re.match(rf" {{1,7}}[\"']?name[\"']?\s*:\s*{word}\s*(#.*)?$", line):
                    faults.append(f"{path.name}: another job is called {job}: {line.strip()[:80]!r}")
if only_print:
    print("\n".join("\n".join([f"== {place}", *lines]) for place, lines in now.items()))
    sys.exit(0)
pinned, lines = {}, None
for line in pin_file.read_text().splitlines():
    if line.startswith("== "):
        lines = pinned[line[3:]] = []
    else:
        lines.append(line)
for place in {**pinned, **now}:
    was, there = pinned.get(place), now.get(place)
    if was != there:
        other = [*(f"-{x.strip()}" for x in was or [] if x not in (there or [])), *(f"+{x.strip()}" for x in there or [] if x not in (was or []))]
        faults.append(f"{place} is not as it is pinned in {pin_file}: {'; '.join(other)[:200] or 'another order'}")
for f in faults:
    print("FAIL", f)
if not faults:
    print("ok   the eight required checks are there, start for every pull request and cannot be skipped")
sys.exit(bool(faults))
PY
