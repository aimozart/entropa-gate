#!/usr/bin/env bash
# Print the modules whose paths changed since a base commit (default: the previous commit). Used to run only what changed.
#   scripts/ci/changed.sh [base]
set -euo pipefail
cd "$(dirname "$0")/../.."
base=${1:-HEAD~1}
# a list that cannot be read, or holds nothing, is an error: an empty answer would look like "nothing changed"
mods=$(jq -r 'keys[]' scripts/ci/modules.json)
[ -n "$mods" ] || { echo "scripts/ci/modules.json names no module" >&2; exit 1; }
# a base this clone does not have (the first push of a branch, a rewritten branch, a run started by hand): nothing to compare with
git cat-file -e "$base^{commit}" 2>/dev/null || { printf '%s\n' "$mods"; exit 0; }
# --no-renames: a file moved out of a module is a change to that module too
files=$(git diff --name-only --no-renames "$base" HEAD)
# a change to the lockfile, the workspace manifest or these pipelines themselves touches every module
if grep -qE '^(Cargo\.toml|Cargo\.lock|rust-toolchain|scripts/ci/|\.github/workflows/modules\.yml)' <<< "$files"; then printf '%s\n' "$mods"; exit 0; fi
for m in $mods; do
  paths=$(jq -r --arg m "$m" '.[$m].paths[]' scripts/ci/modules.json)
  for p in $paths; do
    if grep -q "^$p" <<< "$files"; then echo "$m"; break; fi
  done
done
