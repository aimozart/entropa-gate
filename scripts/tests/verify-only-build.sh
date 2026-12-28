#!/usr/bin/env bash
# The bundle verifier builds on its own, without the features other crates switch on for their shared dependencies: native,
# and for wasm32 when a toolchain with that target is at hand. Locked; the crates
# the lock file names are fetched first (not when the caller sets CARGO_NET_OFFLINE). Usage: scripts/tests/verify-only-build.sh
set -u
cd "$(dirname "$0")/../.."
rc=0
if [ "${CARGO_NET_OFFLINE:-}" != true ] && ! out=$(cargo fetch --locked 2>&1); then
  echo "FAIL cargo fetch --locked: $(echo "$out" | grep -m2 '^error' | tr '\n' ' ')"; exit 1
fi
if out=$(RUSTFLAGS="-D warnings" cargo check --locked -p entropa-bundle-verify 2>&1); then
  echo "OK   entropa-bundle-verify alone (native)"
else
  echo "FAIL entropa-bundle-verify alone (native): $(echo "$out" | grep -m2 '^error' | tr '\n' ' ')"; rc=1
fi
if [ -d "$(rustc +stable --print sysroot 2>/dev/null)/lib/rustlib/wasm32-unknown-unknown" ]; then
  scripts/tests/wasm-verify-build.sh entropa-bundle-verify || rc=1
else
  echo "SKIP wasm32: no stable toolchain with that target here"
fi
exit $rc
