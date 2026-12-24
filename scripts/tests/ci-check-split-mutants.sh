#!/usr/bin/env bash
# The CI-SPLIT guard (ci-check-split.sh) is run on copies of ci.yml and check.sh, each changed in one way that would let a
# failing or skipped part of the pull request gate count as passed, or lower a bar; it must fail on every copy, and pass on
# the unchanged files. Each change must apply exactly once to today's files, so the list cannot go stale unnoticed.
set -uo pipefail
cd "$(dirname "$0")/../.."
python3 - <<'PY'
import os, shutil, subprocess, sys, tempfile
W, C = ".github/workflows/ci.yml", "scripts/check.sh"
M = [
 ("lint step || true", W, "run: scripts/check.sh lint\n", "run: scripts/check.sh lint || true\n"),
 ("job continue-on-error", W, "  check-test:\n    runs-on:", "  check-test:\n    continue-on-error: true\n    runs-on:"),
 ("check.sh step if: false", W, "      - name: test (default features)\n        run:", "      - name: test (default features)\n        if: false\n        run:"),
 ("aggregate line || true", W, 'test "${{ needs.check-test.result }}" = success\n', 'test "${{ needs.check-test.result }}" = success || true\n'),
 ("aggregate if: success()", W, "    if: always()\n    needs: [check-lint", "    if: success()\n    needs: [check-lint"),
 ("stage swapped", W, "run: scripts/check.sh test\n", "run: scripts/check.sh lint\n"),
 ("check.sh step continue-on-error", W, "      - name: test (all features)\n        run:", "      - name: test (all features)\n        continue-on-error: true\n        run:"),
 ("|| exit 0 block", W, "        run: scripts/check.sh test-all\n", "        run: |\n          scripts/check.sh test-all || exit 0\n"),
 ("job if: false", W, "  check-lint:\n", "  check-lint:\n    if: false\n"),
 ("needs entry removed", W, "needs: [check-lint, check-test, check-test-all]", "needs: [check-lint, check-test]"),
 ("case cap lowered in one job", W, "  check-test:\n    runs-on: ubuntu-24.04\n", "  check-test:\n    runs-on: ubuntu-24.04\n    env:\n      AT2_CASES: \"20\"\n"),
 ("case cap lowered in one step", W, "      - name: test (default features)\n        run:", "      - name: test (default features)\n        env:\n          HARDENING_CASES: \"20\"\n        run:"),
 ("aggregate job continue-on-error", W, "    if: always()\n    needs: [check-lint", "    if: always()\n    continue-on-error: true\n    needs: [check-lint"),
 ("check.sh test line removed", C, "want test-all && cmds+=('cargo test --workspace --all-features --locked')\n", ""),
 ("check.sh test line commented out", C, "want test && cmds+=('cargo test --workspace --locked')\n", "# want test && cmds+=('cargo test --workspace --locked')\n"),
]
def run(tree):
    return subprocess.run(["bash", os.path.join(tree, "scripts/tests/ci-check-split.sh")], capture_output=True, text=True).returncode
def copy(d):
    for f in (W, C, "scripts/tests/ci-check-split.sh"):
        os.makedirs(os.path.join(d, os.path.dirname(f)), exist_ok=True)
        shutil.copy(f, os.path.join(d, f))
bad = 0
with tempfile.TemporaryDirectory() as d:
    copy(d)
    if run(d) != 0:
        print("FAIL the guard fails on the unchanged files"); bad += 1
    for name, f, a, b in M:
        src = open(f).read()
        if src.count(a) != 1:
            print(f"FAIL mutant '{name}' does not apply exactly once to {f}"); bad += 1; continue
        copy(d)
        open(os.path.join(d, f), "w").write(src.replace(a, b))
        if run(d) == 0:
            print(f"FAIL the guard passes with: {name}"); bad += 1
        else:
            print(f"ok   caught: {name}")
if bad:
    print(f"FAIL {bad}"); sys.exit(1)
print(f"ok   the CI-SPLIT guard catches all {len(M)} changes and passes the unchanged files")
PY
