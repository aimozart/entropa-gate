#!/usr/bin/env bash
# No Rust code in crates/ reads /dev/urandom (it does not exist on Windows); randomness comes from getrandom. Covers every crate,
# product and test code; no-urandom-keys.sh keeps its narrower check of the key-generating crates.
set -uo pipefail
cd "$(dirname "$0")/../.."
hits="$(git grep -n '/dev/urandom' -- 'crates/*.rs')"
[ -z "$hits" ] && { echo "ok   no /dev/urandom in crates/"; exit 0; }
echo "FAIL /dev/urandom read in crates/:"; echo "$hits"; exit 1
