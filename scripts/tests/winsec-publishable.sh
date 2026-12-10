#!/usr/bin/env bash
# Guard: crates/winsec carries what crates.io needs, so entropa-core (which depends on it) can still be published.
set -u
cd "$(dirname "$0")/../.." || exit 2
m=crates/winsec/Cargo.toml
fails=0
for k in name version edition description license repository readme; do
  grep -qE "^$k(\.workspace)? = " "$m" || { echo "FAIL $m has no $k"; fails=$((fails + 1)); }
done
grep -q '^publish = false' "$m" && { echo "FAIL $m says publish = false"; fails=$((fails + 1)); }
r=$(sed -n 's/^readme = "\(.*\)"/\1/p' "$m"); [ -n "$r" ] && [ -s "crates/winsec/$r" ] || { echo "FAIL the readme file is missing"; fails=$((fails + 1)); }
grep -q 'entropa-winsec = { path = "../winsec", version = "' crates/core/Cargo.toml || { echo "FAIL core's winsec dependency has no version (crates.io needs one)"; fails=$((fails + 1)); }
echo "RESULT: $fails failed"
[ "$fails" = 0 ]
