#!/usr/bin/env bash
# Key generation is portable: the crates that create keys (gate, platinum, release) take their random seed from getrandom, not from
# /dev/urandom (which does not exist on Windows).
set -uo pipefail
cd "$(dirname "$0")/../.."
hits="$(git grep -n '/dev/urandom' -- crates/gate/src crates/platinum/src crates/release/src)"
[ -z "$hits" ] && { echo "ok   no /dev/urandom in gate, platinum or release sources"; exit 0; }
echo "FAIL /dev/urandom read in key-generating code:"; echo "$hits"; exit 1
