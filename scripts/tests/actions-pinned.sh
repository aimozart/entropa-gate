#!/usr/bin/env bash
# Every action a workflow uses is pinned by its full commit SHA (a tag such as @v4 can be moved to other code).
set -uo pipefail
cd "$(dirname "$0")/../.."
bad=$(grep -nE '^[[:space:]]*-?[[:space:]]*uses:' .github/workflows/*.yml | grep -vE 'uses:[[:space:]]*[^[:space:]@]+@[0-9a-f]{40}([[:space:]]|$)' || true)
if [ -n "$bad" ]; then echo "FAIL actions-pinned: not pinned by commit SHA:"; echo "$bad"; exit 1; fi
echo "ok actions-pinned"
