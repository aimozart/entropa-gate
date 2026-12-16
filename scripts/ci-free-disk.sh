#!/usr/bin/env bash
# Frees disk on a GitHub-hosted runner before the build: removes preinstalled toolchains no job here uses (.NET, Android, Haskell,
# CodeQL, Swift, Julia) and prints the free disk before and after. Outside GitHub Actions it prints the free disk and removes nothing.
set -uo pipefail
echo "free disk before:"; df -h / | sed 's/^/  /'
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "not on a GitHub Actions runner: nothing removed"; exit 0; }
for d in /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL /usr/share/swift /usr/local/julia*; do
  [ -e "$d" ] || continue
  sudo rm -rf -- "$d"
  echo "removed $d"
done
echo "free disk after:"; df -h / | sed 's/^/  /'
