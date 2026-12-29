#!/usr/bin/env bash
# scripts/check-public-docs.sh still finds problems in docs/public (claims whose evidence pointer is missing or is not a file).
# Until they are repaired their number may not grow: this fails when there are more than CEILING. When some are repaired, set
# CEILING to the new number; it only ever goes down.
# Usage: scripts/tests/public-docs-ceiling.sh [DIR]   (default docs/public)
set -uo pipefail
cd "$(dirname "$0")/../.."
CEILING=28
out=$(scripts/check-public-docs.sh "${1:-docs/public}" 2>&1); rc=$?
case "$rc" in
  0) n=0 ;;
  1) n=$(printf '%s\n' "$out" | tail -1 | sed -nE 's/^([0-9]+) problem\(s\)$/\1/p') ;;
  *) n= ;;
esac
[ -n "$n" ] || { printf '%s\n' "$out"; echo "FAIL the check of the public documents did not run to its end (exit $rc)"; exit 1; }
if [ "$n" -gt "$CEILING" ]; then printf '%s\n' "$out"; echo "FAIL $n problems in the public documents, at most $CEILING are allowed"; exit 1; fi
echo "ok   $n problems in the public documents (at most $CEILING)"
[ "$n" -eq "$CEILING" ] || echo "note: set CEILING in $0 to $n"
