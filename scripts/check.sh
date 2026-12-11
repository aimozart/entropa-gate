#!/usr/bin/env bash
# The standard gate: fmt, clippy -D warnings, test --locked, doc, deny, audit, plus the public-readiness preflight (S0j). Needs docker only.
set -euo pipefail
source "$(dirname "$0")/lib-docker.sh"
[ -d "$ROOT/admin-ui/dist" ] || "$ROOT/scripts/build-admin-ui.sh"
scripts/check-site-links.sh
scripts/tests/windows-names.sh
scripts/tests/gitattributes-lf.sh
scripts/tests/cfg-unix.sh
scripts/tests/no-urandom-keys.sh
scripts/tests/cfg-unix-tests.sh
scripts/tests/no-urandom.sh
scripts/tests/no-unsafe-outside-winsec.sh
scripts/tests/winsec-publishable.sh
scripts/tests/ci-platforms.sh
scripts/tests/keys-unix-tests.sh
scripts/tests/visible-skips.sh
scripts/tests/script-fakes-unix.sh
scripts/tests/scratch-names-unique.sh
scripts/tests/container-limits.sh
scripts/tests/container-caps.sh
scripts/tests/mutants-speed.sh
scripts/tests/build-admin-ui-retry.sh
scripts/tests/gitignore-baseline.sh
scripts/tests/governance-checks.sh
scripts/preflight-if-vendored.sh
scripts/tests/public-gitignore.sh
scripts/tests/vendor-optional.sh
scripts/tests/ci-case-caps.sh
scripts/tests/ci-quality.sh
scripts/tests/ci-triggers.sh
scripts/tests/ci-deps-opt.sh
scripts/tests/ci-knobs.sh
scripts/tests/ci-split.sh
scripts/tests/detector-pinned-only.sh
in_dev bash -ec '
set -x
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
# the m10 test of entropa-standards drives the real release node binary; without it m10 would skip
cargo build --release --locked -p entropa-platinum
cargo test --workspace --locked
# h13_props measures heap growth only with one test thread (the reading is process-wide), so its heap budget is asserted here
cargo test --locked -p entropa-standards --test h13_props -- --test-threads=1
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo audit
'
