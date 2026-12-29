#!/usr/bin/env bash
# The try_request harness starts its server even when the port it tries first is already in use (by another fuzz worker or
# an outgoing connection). It once panicked then, and left a crash file for an input that replays clean.
# Needs cargo-fuzz on a nightly toolchain, so it is run by hand, not by scripts/check.sh.
set -euo pipefail
cd "$(dirname "$0")/../../crates/try-http"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/fuzz/target}"
cargo +nightly fuzz build try_request
bin="$CARGO_TARGET_DIR/$(rustc -vV | sed -n 's/^host: //p')/release/try_request"
W=$(mktemp -d)
printf '!' > "$W/input" # an odd first byte: the half that starts the server
cat > "$W/hold.py" <<'P'
import socket, sys, time
held = []
# bound, not listening: what another socket using the port looks like to the server
for port in (20000 + int(sys.argv[1]) % 20000, 10000 + int(sys.argv[1]) % 22000):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
        held.append(s)
    except OSError:
        pass  # already in use: held all the same
open(sys.argv[2], "w").write("held")
time.sleep(60)
P
# the holder takes the ports of this shell's process id, which the harness keeps through exec
rc=0
timeout 90 bash -c 'python3 -I "$1/hold.py" $$ "$1/ready" >/dev/null 2>&1 & for i in $(seq 100); do [ -s "$1/ready" ] && break; sleep 0.1; done; [ -s "$1/ready" ] || exit 99; exec "$2" -artifact_prefix="$1/" "$1/input"' _ "$W" "$bin" >"$W/out" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
  echo "ok   the harness started its server with the port taken"
else
  echo "FAIL try_request with its port taken: exit $rc"
  grep -A2 panicked "$W/out" || tail -5 "$W/out"
  exit 1
fi
