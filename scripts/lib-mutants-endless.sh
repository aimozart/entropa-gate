# Sourced by scripts/mutants.sh and scripts/mutants-verdict.sh.
# endless_only LIST PREFIX < timeout.txt    true when the changes that ran too long are exactly those of LIST (scripts/mutants-endless.txt)
#                                           whose path starts with PREFIX; prints each one that is not, and how many were as named
endless_only() {
  local named late new gone l result=0
  [ -f "$1" ] || { echo "no list $1"; return 1; }
  named="$(grep -vE '^(#|$)' "$1" | awk -v p="$2" 'index($0, p) == 1' | sort || true)"
  late="$(sed -E 's/^([^:]+:[0-9]+):[0-9]+: /\1: /' | sort)"
  new="$(comm -13 <(printf '%s\n' "$named") <(printf '%s\n' "$late") | grep . || true)"
  gone="$(comm -23 <(printf '%s\n' "$named") <(printf '%s\n' "$late") | grep . || true)"
  while IFS= read -r l; do [ -z "$l" ] || { echo "ran too long and is not named: $l"; result=1; }; done <<< "$new"
  while IFS= read -r l; do [ -z "$l" ] || { echo "named as endless, and it did not run too long: $l"; result=1; }; done <<< "$gone"
  [ "$result" != 0 ] || echo "$(grep -c . <<< "$late" || true) endless loop(s), each named in $(basename "$1")"
  return "$result"
}
