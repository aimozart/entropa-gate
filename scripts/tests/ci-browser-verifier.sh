#!/usr/bin/env bash
# The browser (wasm) verifier must be built and run over the bundle corpus in CI, not only on a developer's machine: some
# workflow that runs on pull requests has a step that calls scripts/bv1-build.sh, and that workflow pins every action by
# commit SHA and reads the repository only (contents: read).
set -uo pipefail
cd "$(dirname "$0")/../.."
files=$(grep -lE '^[[:space:]]*(-[[:space:]]+)?run:.*scripts/bv1-build\.sh' .github/workflows/*.yml 2>/dev/null || true)
[ -n "$files" ] || { echo "FAIL ci-browser-verifier: no workflow step runs scripts/bv1-build.sh"; exit 1; }
rc=0
for f in $files; do
  grep -qE '^[[:space:]]+pull_request:' "$f" || { echo "FAIL ci-browser-verifier: $f does not run on pull requests"; rc=1; }
  grep -qE '^[[:space:]]*contents:[[:space:]]*read' "$f" || { echo "FAIL ci-browser-verifier: $f does not set contents: read"; rc=1; }
  if grep -nE '^[[:space:]]*-?[[:space:]]*uses:' "$f" | grep -vE '@[0-9a-f]{40}([[:space:]]|$)'; then
    echo "FAIL ci-browser-verifier: $f has an action not pinned by commit SHA"; rc=1
  fi
  if grep -qiE 'continue-on-error:[[:space:]]*true' "$f"; then
    echo "FAIL ci-browser-verifier: $f lets a step fail without failing the job"; rc=1
  fi
done
[ $rc -eq 0 ] && echo "ok ci-browser-verifier"
exit $rc
