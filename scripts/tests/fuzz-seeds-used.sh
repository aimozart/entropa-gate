#!/usr/bin/env bash
# Every fuzz target that has a tracked seeds directory (crates/<crate>/fuzz/seeds/<target>) is fuzzed from those seeds:
#  1. the seeds directory belongs to a real target (crates/<crate>/fuzz/fuzz_targets/<target>.rs);
#  2. the command scripts/fuzz.sh runs for it (printed by its dry run, with a stand-in docker so nothing is built or run)
#     passes the seeds directory as a corpus directory;
#  3. and not as the first one: libFuzzer writes the inputs it finds into the first directory, and the seeds are tracked
#     files, so the first directory must be the target's working corpus (fuzz/corpus/<target>).
# A target without seeds is still run (its command is printed and names no seeds directory).
set -uo pipefail
cd "$(dirname "$0")/../.."
stub="$(mktemp -d)"
trap 'rm -rf "$stub"' EXIT
printf '#!/bin/sh\nexit 0\n' >"$stub/docker"
chmod 755 "$stub/docker"
fail=0
bad() { echo "FAIL $*"; fail=$((fail + 1)); }
# the command fuzz.sh prints for one crate and target, or nothing
run_line() {
  PATH="$stub:$PATH" ENTROPA_DEV_DRY_RUN=1 FUZZ_CRATE="$1" bash scripts/fuzz.sh "$2" 1 2>/dev/null | grep -F "fuzz run $2" | tail -n 1
}
seeded=0
for d in $(git ls-files 'crates/*/fuzz/seeds/*/*' | awk -F/ '{print $2"/"$5}' | sort -u); do
  crate="${d%/*}" target="${d#*/}"
  seeded=$((seeded + 1))
  [ -f "crates/$crate/fuzz/fuzz_targets/$target.rs" ] || { bad "$crate/$target: seeds for a target that does not exist"; continue; }
  line="$(run_line "$crate" "$target")"
  [ -n "$line" ] || { bad "$crate/$target: scripts/fuzz.sh printed no command for it"; continue; }
  # the corpus directories: the words after the target name, up to the libFuzzer options after --
  args="${line#*fuzz run $target}"
  args="${args%% -- *}"
  read -r -a dirs <<<"$args"
  found=0
  for x in "${dirs[@]}"; do [ "$x" = "fuzz/seeds/$target" ] && found=1; done
  if [ $found -eq 0 ]; then
    bad "$crate/$target: scripts/fuzz.sh does not pass fuzz/seeds/$target"
  elif [ "${dirs[0]}" = "fuzz/seeds/$target" ]; then
    bad "$crate/$target: the seeds are the first corpus directory, so new inputs would be written into them"
  elif [ "${dirs[0]}" != "fuzz/corpus/$target" ]; then
    bad "$crate/$target: the first corpus directory is ${dirs[0]}, not fuzz/corpus/$target"
  fi
done
[ $seeded -gt 0 ] || bad "no seeds directory found (the check would pass on nothing)"
# a target without seeds is run, and no seeds directory is named for it
for f in $(git ls-files 'crates/*/fuzz/fuzz_targets/*.rs'); do
  crate="$(echo "$f" | cut -d/ -f2)" target="$(basename "$f" .rs)"
  [ -n "$(git ls-files "crates/$crate/fuzz/seeds/$target/")" ] && continue
  line="$(run_line "$crate" "$target")"
  [ -n "$line" ] || { bad "$crate/$target (no seeds): scripts/fuzz.sh printed no command for it"; continue; }
  case "$line" in *"fuzz/seeds/$target"*) bad "$crate/$target (no seeds): a missing seeds directory is passed";; esac
done
if [ $fail -gt 0 ]; then echo "FAIL $fail"; exit 1; fi
echo "ok   every seeded fuzz target is run from its seeds ($seeded targets), after its working corpus"
