#!/usr/bin/env bash
# The HTTP services serve through crates/http-limits, which bounds every connection. A server started another way would
# have no limits, so it is refused here unless it is listed below with its own.
set -euo pipefail
cd "$(dirname "$0")/../.."
# own connection limits (contact, platinum, try-http), or compiled for tests only (fake_firestore)
own='^(crates/contact/src/lib\.rs|crates/platinum/src/serve\.rs|crates/try-http/src/server\.rs|crates/api/src/fake_firestore\.rs):'
found=$(git grep -nE 'axum::serve|serve_connection|hyper::server::conn|hyper_util::server|axum_server|use axum::.*\bserve\b' \
  -- 'crates/*.rs' ':!crates/http-limits' ':!crates/*/tests/*' ':!crates/*/fuzz/*' | grep -vE "$own" || true)
if [ -n "$found" ]; then
  echo "$found"
  echo "FAIL: a server outside crates/http-limits"
  exit 1
fi
echo "one serving layer: ok"
