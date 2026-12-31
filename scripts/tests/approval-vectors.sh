#!/usr/bin/env bash
# The approval v2 vectors come from an independent generator whose plain BLAKE3 must first reproduce every hash in the
# v1 vectors (made with the blake3 package); the v2 file must be exactly what that generator prints, and the v3 file what its own prints.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -I -B docs/evidence/a6-gen-vectors.py --check
python3 -I -B docs/evidence/approval-v3-gen-vectors.py --check
