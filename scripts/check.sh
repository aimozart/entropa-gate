#!/usr/bin/env bash
# The standard gate: fmt, clippy -D warnings, test --locked, doc, deny, audit, plus the public-readiness preflight (S0j). Needs docker only.
# Optional stage, so CI can run the gate as parallel jobs: lint (the guard scripts, fmt, both clippy runs, doc, deny, audit),
# test (test, default features) or test-all (test, all features). No stage runs every stage, in the order it always had.
set -euo pipefail
stage="${1:-all}"
case "$stage" in
  all) ;;
  lint) ;;
  test) ;;
  test-all) ;;
  *) echo "usage: scripts/check.sh [lint|test|test-all]" >&2; exit 2 ;;
esac
want() { [ "$stage" = all ] || [ "$stage" = "$1" ]; }
source "$(dirname "$0")/lib-docker.sh"
[ -d "$ROOT/admin-ui/dist" ] || "$ROOT/scripts/build-admin-ui.sh"
if want lint; then
scripts/check-site-links.sh
scripts/tests/windows-names.sh
scripts/tests/one-serve-layer.sh
scripts/tests/pkg1-atomic.sh
scripts/tests/pkg1-which-build.sh
scripts/tests/child-kill-check.sh
scripts/tests/gitattributes-lf.sh
scripts/tests/cfg-unix.sh
scripts/tests/no-urandom-keys.sh
scripts/tests/ci-package-static.sh
scripts/tests/ci-concurrency.sh
scripts/tests/checks-are-run.sh
scripts/tests/checks-are-run-cases.sh
scripts/tests/check-public-docs.sh
scripts/tests/public-docs-ceiling.sh
scripts/tests/repro-compare.sh
scripts/tests/build-admin-ui-network.sh
scripts/tests/cfg-unix-tests.sh
scripts/tests/ci-browser-verifier.sh
scripts/tests/actions-pinned.sh
scripts/tests/node-backup-rule.sh
scripts/tests/approval-vectors.sh
scripts/tests/served-pages-safe.sh
scripts/tests/no-urandom.sh
scripts/tests/no-unsafe-outside-winsec.sh
scripts/tests/winsec-publishable.sh
scripts/tests/crates-publishable.sh
scripts/tests/release-needs-reviewer.sh
scripts/tests/crates-batch2-ready.sh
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
scripts/tests/ci-nightly.sh
scripts/tests/mutants-verdict.sh
scripts/tests/mutants-endless.sh
scripts/tests/fuzz-locks-agree.sh
scripts/tests/build-admin-ui-retry.sh
scripts/tests/gitignore-baseline.sh
scripts/tests/public-guard-names.sh
scripts/tests/governance-checks.sh
scripts/preflight-if-vendored.sh
scripts/tests/public-gitignore.sh
scripts/tests/vendor-optional.sh
scripts/tests/ci-case-caps.sh
scripts/tests/verify-only-build.sh
scripts/tests/ci-quality.sh
scripts/tests/ci-triggers.sh
scripts/tests/ci-required-jobs.sh
scripts/tests/ci-required-jobs-cases.sh
scripts/tests/ci-deps-opt.sh
scripts/tests/ci-knobs.sh
scripts/tests/ci-split.sh
scripts/tests/ci-disk.sh
scripts/tests/detector-pinned-only.sh
scripts/tests/ci-check-split.sh
scripts/tests/ci-check-split-mutants.sh
scripts/tests/fuzz-seeds-used.sh
scripts/tests/ci-modules.sh
fi
cmds=("set -x")
want lint && cmds+=('cargo fmt --all -- --check' 'cargo clippy --workspace --all-targets --locked -- -D warnings')
want test && cmds+=('cargo test --workspace --locked')
want lint && cmds+=('cargo clippy --workspace --all-targets --all-features --locked -- -D warnings')
want test-all && cmds+=('cargo test --workspace --all-features --locked')
want lint && cmds+=('RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked' 'cargo deny check' 'cargo audit')
in_dev bash -ec "$(printf '%s\n' "${cmds[@]}")"
