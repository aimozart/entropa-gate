#!/usr/bin/env bash
# The test that a target's leftover child is stopped must be able to fail on every platform it runs on: it may not decide
# from /proc (macOS has none, so every process looks stopped there), it keeps a control that a running child is reported,
# and the macOS job runs it.
set -u
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
t=crates/check/tests/survivors2.rs; wf=.github/workflows/platforms.yml
grep -v '^[[:space:]]*//' "$t" | grep -q '/proc' && bad "$t reads /proc" || ok "$t does not read /proc"
grep -q 'fn t6c_control_a_child_that_is_not_stopped_is_reported' "$t" && ok "the control is there" || bad "no control for a child that is left running"
awk '/^  macos:/{on=1;next} on && /^  [a-z]/{on=0} on' "$wf" | grep -q 'cargo test .*-p entropa-check .*--test survivors2' &&
  ok "the macOS job runs it" || bad "the macOS job does not run it"
exit $fail
