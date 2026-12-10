#!/usr/bin/env bash
# The detector child program must be pinned in any product path: the pinned constructors exist, the unpinned ones say in their doc that
# they are for tests only, and no non-test source file outside the runtime crate calls an unpinned constructor.
set -uo pipefail
cd "$(dirname "$0")/../.."
lib=crates/detector-runtime/src/lib.rs
fails=0
say() { echo "FAIL $*"; fails=$((fails + 1)); }
grep -q 'pub fn pinned(' "$lib" || say "no pinned constructor in $lib"
[ "$(grep -c 'pub fn pinned(' "$lib")" -ge 2 ] || say "both the Supervisor and the SupervisedDetector need a pinned constructor"
# the doc block right above each unpinned `pub fn new(` must say TEST ONLY
n_new=$(grep -c 'pub fn new(' "$lib")
n_doc=$(awk '/^ *\/\/\//{doc=doc $0} /pub fn new\(/{ if (doc ~ /TEST ONLY/) c++ } !/^ *\/\/\//{ if ($0 !~ /pub fn new\(/) doc="" } END{print c+0}' "$lib")
[ "$n_new" -eq "$n_doc" ] || say "$((n_new - n_doc)) unpinned constructor(s) in $lib without TEST ONLY in their doc"
while IFS= read -r hit; do say "unpinned detector constructor in product code: $hit"; done < <(
  git ls-files 'crates/*/src/*.rs' 'crates/*/src/**/*.rs' | grep -v '^crates/detector-runtime/' |
    xargs grep -nE '(Supervisor|SupervisedDetector)::new\(' 2>/dev/null)
echo "RESULT: $fails failed"
[ "$fails" -eq 0 ]
