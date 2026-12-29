#!/usr/bin/env bash
# The Linux package tests that need no static package build, in the pinned image: the licence text choice, the installer
# under odd prefixes and failed installs, the build script without a container image, upgrade, rollback and uninstall on packages
# assembled from a release build, and the monitor of a node directory with its failure drills, which need the same release build.
# Not here: scripts/tests/pkg1-install.sh and pkg1-bite.sh. They test the static package of scripts/pkg1-build.sh, which
# needs a systemd user scope, a container engine and minisign: see .github/workflows/package-static.yml.
set -euo pipefail
source "$(dirname "$0")/../lib-docker.sh"
in_dev bash -ec '
  scripts/tests/pkg1-license-source.sh
  scripts/tests/pkg1-paths.sh
  scripts/tests/pkg1-no-image.sh
  cargo build --release --locked -p entropa-gate -p entropa-release
  bash scripts/tests/pkg1-upgrade.sh
  bash scripts/tests/node-monitor.sh
  bash scripts/tests/failure-drills.sh
'
