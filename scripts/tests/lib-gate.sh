# For the script tests that run the real program: sourced, never run. `gate_under_test GIVEN` sets GATE to the program GIVEN (an
# absolute path), or, when nothing is given, to one built here from the sources as they are now: a program left in the build folder
# may be of another commit. Prints which one it is; ends the test when there is none.
gate_under_test() {
  if [ -n "$1" ]; then GATE=$1
  else
    cargo build --release --locked -p entropa-gate || { echo "FAIL the program under test does not build"; exit 1; }
    GATE="${CARGO_TARGET_DIR:-target}/release/entropa-gate"
  fi
  case "$GATE" in /*) ;; *) GATE="$PWD/$GATE" ;; esac
  [ -x "$GATE" ] || { echo "FAIL no program at $GATE"; exit 1; }
  echo "program under test: $GATE ($([ -n "$1" ] && echo given || echo "built now"), sha256 $(sha256sum "$GATE" | cut -c1-16))"
}
