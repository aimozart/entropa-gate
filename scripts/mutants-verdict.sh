#!/usr/bin/env bash
# Mutation testing of the files that decide whether a ledger is called OK. Each change is given to the tests of entropa-core,
# entropa-ledger AND entropa-nodecore, always at full strength (ENTROPA_FAST_TESTS=0), so a missed change needs no second run.
# One test is left out: it compares two times, fails now and then on a busy machine, and would count a change as caught by chance.
# Usage: scripts/mutants-verdict.sh list            every change, one on a line, in target/mutants/verdict-list.txt, and their number
#        scripts/mutants-verdict.sh shard K N       the changes of part K of N (K from 0), report in target/mutants/verdict-K
#        scripts/mutants-verdict.sh total DIR N     DIR holds verdict-list.txt and the N reports: every listed change must be in
#                                                   exactly one of them; prints the totals and fails for any change missed, for one that ran
#                                                   too long and is not named in scripts/mutants-endless.txt (or the other way round), for a
#                                                   part that caught nothing, and where the changes that do not build are not
#                                                   exactly those named in scripts/mutants-verdict-unviable.txt
# Used by .github/workflows/mutants-verdict.yml. Timeout for one change: ENTROPA_MUTANTS_TIMEOUT, else 1200 s.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/lib-mutants-endless.sh"
# only for the runs that need the container: loading it builds one
container() {
  source "$here/lib-docker.sh"
  # on a fresh checkout it does not exist, and cargo mutants does not make the parent of a report
  reports="${ENTROPA_TARGET_CACHE:-$ROOT/target}/mutants"; mkdir -p "$reports"
}
files=(
  crates/nodecore/src/lib.rs
  crates/ledger/src/{raw,store,header,bundle,pins}.rs
  crates/core/src/{merkle,anchor}.rs
  crates/core/src/transparency_log/{mod,checkpoint,record}.rs
)
usage() { sed -n 's/^# \(Usage: \|       \)/\1/p' "$0" >&2; exit 64; }
number() { [[ "$1" =~ ^(0|[1-9][0-9]{0,2})$ ]] || usage; }
mutants() {
  local args=(); for f in "${files[@]}"; do args+=(--file "$f"); done
  export ENTROPA_FAST_TESTS=0
  # CARGO_TARGET_DIR unset: see scripts/mutants.sh
  IN_DEV_PASS_ENV="ENTROPA_FAST_TESTS ${IN_DEV_PASS_ENV:-}" in_dev env -u CARGO_TARGET_DIR cargo mutants \
    --package entropa-core --package entropa-ledger --package entropa-nodecore "${args[@]}" "$@"
}
case "${1:-}" in
  list)
    [ $# = 1 ] || usage; container
    mutants --list > "$reports/verdict-list.raw"
    grep '^crates/' "$reports/verdict-list.raw" > "$reports/verdict-list.txt"
    for f in "${files[@]}"; do
      n="$(grep -c "^$f:" "$reports/verdict-list.txt" || true)"
      echo "$n $f"; [ "$n" -gt 0 ] || { echo "no change in $f: was it moved?" >&2; exit 1; }
    done
    echo "changes: $(wc -l < "$reports/verdict-list.txt")";;
  shard)
    [ $# = 3 ] || usage; number "$2"; number "$3"; [ "$2" -lt "$3" ] || usage; container
    code=0
    mutants --test-package entropa-core,entropa-ledger,entropa-nodecore --sharding round-robin --shard "$2/$3" --jobs 1 \
      --timeout "${ENTROPA_MUTANTS_TIMEOUT:-1200}" --output "/work/target/mutants/verdict-$2" \
      -- -- --skip a1_the_last_appends_of_a_long_ledger_cost_no_more_than_twice_the_first || code=$?
    # 2: missed changes, 3: a change ran too long. Both are results; `total` fails for them once every part is there
    case $code in 0|2|3) echo "part $2 of $3 ended with $code";; *) echo "part $2 of $3 FAILED with $code: no result" >&2; exit "$code";; esac;;
  total)
    [ $# = 3 ] || usage; number "$3"; dir="$2"; bad=0
    list="$dir/verdict-list.txt"; [ -s "$list" ] || { echo "no list in $dir" >&2; exit 1; }
    seen="$(mktemp)"
    for ((k = 0; k < $3; k++)); do
      out="$dir/verdict-$k/mutants.out"
      [ -f "$out/outcomes.json" ] || { echo "part $k has no report" >&2; bad=1; continue; }
      cat "$out"/{caught,missed,timeout,unviable}.txt > "$seen.part"; cat "$seen.part" >> "$seen"
      [ ! -s "$seen.part" ] || [ -s "$out/caught.txt" ] || { echo "part $k caught none of its $(wc -l < "$seen.part") changes"; bad=1; }
    done
    for f in "$list" "$seen"; do
      odd="$(grep -cvE '^crates/[^:]+:[0-9]+:[0-9]+: .' "$f" || true)"
      [ "$odd" = 0 ] || { echo "$odd line(s) that are not a change in $([ "$f" = "$list" ] && echo the list || echo the reports)"; bad=1; }
    done
    left="$(comm -23 <(sort "$list") <(sort "$seen"))"; more="$(comm -13 <(sort "$list") <(sort "$seen"))"
    [ -z "$left" ] || { echo "listed and in no report:"; echo "$left"; bad=1; }
    [ -z "$more" ] || { echo "in a report twice, or not listed:"; echo "$more"; bad=1; }
    echo "changes listed: $(wc -l < "$list"), in the reports: $(wc -l < "$seen")"
    for kind in caught unviable missed timeout; do
      all="$(cat "$dir"/verdict-*/mutants.out/$kind.txt 2>/dev/null | sort || true)"
      echo "$kind: $(grep -c . <<< "$all" || true)"
      case $kind in missed) [ -z "$all" ] || { echo "$all"; bad=1; };; timeout) [ -z "$all" ] || echo "$all";; esac
    done
    # a change that ran too long is noticed only where it is named as an endless loop
    cat "$dir"/verdict-*/mutants.out/timeout.txt 2>/dev/null | endless_only "$here/mutants-endless.txt" crates/ || bad=1
    # a change that does not build was not tested: exactly those that a person looked at are let through
    pins="$here/mutants-verdict-unviable.txt"; [ -f "$pins" ] || { echo "no pin file $pins" >&2; exit 1; }
    grep -vE '^(#|$)' "$pins" | sort > "$seen.pins" || true
    cat "$dir"/verdict-*/mutants.out/unviable.txt 2>/dev/null | sed -E 's/^([^:]+):[0-9]+:[0-9]+: /\1: /' | sort > "$seen.unviable" || true
    new="$(comm -13 "$seen.pins" "$seen.unviable")"; gone="$(comm -23 "$seen.pins" "$seen.unviable")"
    [ -z "$new" ] || { echo "does not build and is not pinned:"; echo "$new"; bad=1; }
    [ -z "$gone" ] || { echo "pinned, and it builds now or is gone:"; echo "$gone"; bad=1; }
    exit $bad;;
  *) usage;;
esac
