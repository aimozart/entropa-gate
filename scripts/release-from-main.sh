#!/usr/bin/env bash
# Usage: scripts/release-from-main.sh branch|tag, in a workflow's checkout. Exit 0 only when the run is for main:
#   branch  the run was started on the branch main (GITHUB_REF)
#   tag     the run is for a tag, that tag is what is checked out, and its commit is in origin/main (needs the full history)
# This stops a mistake, not a person who means it: a run uses the workflow file of the ref it was started from, so another
# branch can leave this check out. What holds then are the rules of the environment `release`: its reviewer, and which
# branches and tags may use it.
set -euo pipefail
refuse() { echo "refused: $1. Nothing is published" >&2; exit 1; }
ref="${GITHUB_REF:-}"
case "${1:-}" in
  branch)
    [ "$ref" = refs/heads/main ] || refuse "started from '$ref', and only main may publish" ;;
  tag)
    case "$ref" in refs/tags/?*) ;; *) refuse "'$ref' is not a tag" ;; esac
    head="$(git rev-parse --verify -q HEAD)" || refuse "nothing is checked out"
    tagged="$(git rev-parse --verify -q "$ref^{commit}")" || refuse "the tag '$ref' is not in this checkout"
    [ "$tagged" = "$head" ] || refuse "the tag '$ref' is not what is checked out"
    git rev-parse --verify -q refs/remotes/origin/main >/dev/null || refuse "there is no main to compare with"
    git merge-base --is-ancestor "$head" refs/remotes/origin/main || refuse "the commit of '$ref' is not in main" ;;
  *) refuse "usage: release-from-main.sh branch|tag" ;;
esac
echo "this run is for main"
