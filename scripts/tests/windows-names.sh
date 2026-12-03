#!/usr/bin/env bash
# No tracked path may be one that Windows cannot check out: reserved device names, forbidden characters,
# a trailing dot or space, or two paths that differ only in letter case.
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=$(git ls-files | grep -iE '(^|/)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.[^/]*)?($|/)|[<>:"|?*]|[. ]($|/)' || true)
dup=$(git ls-files | sort -f | uniq -di)
if [ -n "$bad$dup" ]; then echo "FAIL windows-names:"; printf '%s\n' $bad $dup; exit 1; fi
echo "ok windows-names"
