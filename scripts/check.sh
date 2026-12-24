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
scripts/tests/ci-browser-verifier.sh
scripts/tests/actions-pinned.sh
scripts/tests/approval-vectors.sh
scripts/tests/served-pages-safe.sh
scripts/tests/no-urandom.sh
scripts/tests/no-unsafe-outside-winsec.sh
scripts/tests/winsec-publishable.sh
scripts/tests/ci-platforms.sh
scripts/tests/keys-unix-tests.sh
scripts/tests/no-faults-in-release.sh
scripts/tests/no-faults-in-release-cases.sh
scripts/tests/store-file-writes.sh
scripts/tests/store-file-writes-cases.sh
scripts/tests/container-limits.sh
scripts/tests/container-caps.sh
scripts/tests/mutants-speed.sh
scripts/tests/mutants-output-dir.sh
scripts/tests/fuzz-locks-agree.sh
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
scripts/tests/ci-disk.sh
scripts/tests/detector-pinned-only.sh
scripts/tests/ci-check-split.sh
in_dev bash -ec '
set -x
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo audit
'
