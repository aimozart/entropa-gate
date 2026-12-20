#!/usr/bin/env bash
# The mutation run writes its report under the checkout's target directory (/work/target/mutants in the container). On a fresh
# checkout that directory does not exist yet, and cargo mutants cannot create the report's parent: the run must create it first.
# Runs the script in a copy of scripts/ with no target directory, a stand-in docker on PATH and a dry run: nothing is built.
# Usage: scripts/tests/mutants-output-dir.sh
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
mkdir -p "$tmp/root" "$tmp/bin" "$tmp/home"
cp -r "$here" "$tmp/root/scripts"
# docker: every image is present, and nothing else is ever run (the dry run prints the command instead)
printf '#!/bin/sh\nexit 0\n' > "$tmp/bin/docker"
chmod +x "$tmp/bin/docker"
fail=0
out="$(cd "$tmp/root" && HOME="$tmp/home" PATH="$tmp/bin:$PATH" ENTROPA_DEV_DRY_RUN=1 bash scripts/mutants.sh entropa-core 2>&1)"
code=$?
if [ "$code" -ne 0 ]; then echo "FAIL the dry run exited $code: ${out:0:300}"; fail=1; fi
case "$out" in *"--output /work/target/mutants"*) echo "ok   the report goes under /work/target";; *) echo "FAIL no --output /work/target/mutants in: ${out:0:300}"; fail=1;; esac
if [ -d "$tmp/root/target" ]; then echo "ok   the target directory exists before cargo mutants runs"; else echo "FAIL the target directory was not created"; fail=1; fi
# a shared build directory (ENTROPA_TARGET_CACHE) is the one mounted at /work/target, so that one must exist
mkdir -p "$tmp/root2"
cp -r "$here" "$tmp/root2/scripts"
(cd "$tmp/root2" && HOME="$tmp/home" PATH="$tmp/bin:$PATH" ENTROPA_DEV_DRY_RUN=1 ENTROPA_TARGET_CACHE="$tmp/cache" bash scripts/mutants.sh entropa-core >/dev/null 2>&1)
if [ -d "$tmp/cache" ]; then echo "ok   a shared build directory exists before cargo mutants runs"; else echo "FAIL the shared build directory was not created"; fail=1; fi
exit $fail
