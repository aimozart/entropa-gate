#!/usr/bin/env bash
# Usage: scripts/release-needs-reviewer.sh ENVIRONMENT < GitHub's answer about that environment
# (gh api repos/OWNER/REPO/environments/ENVIRONMENT). Exit 0 only when the environment has a rule that a named person must
# approve each run; anything else, an answer that is not understood included, is refused (exit 1).
set -euo pipefail
python3 -c '
import json, sys

def refuse(why):
    sys.exit(f"refused: {why}. Nothing is published. Set yourself as required reviewer: repository Settings, Environments, {sys.argv[1]}")

try:
    env = json.load(sys.stdin)
except ValueError:
    refuse("GitHub gave no answer that can be read")
if not isinstance(env, dict) or env.get("name") != sys.argv[1]:
    refuse(f"there is no environment {sys.argv[1]}")
rules = env.get("protection_rules")
rules = rules if isinstance(rules, list) else []
if not any(isinstance(r, dict) and r.get("type") == "required_reviewers" and r.get("reviewers") for r in rules):
    refuse(f"the environment {sys.argv[1]} asks nobody for a yes")
print(f"the environment {sys.argv[1]} waits for a required reviewer")
' "${1:?usage: release-needs-reviewer.sh ENVIRONMENT}"
