#!/usr/bin/env bash
# An install or upgrade that fails part way (a full disk) leaves what was installed as it was. The package here holds
# stand-in programs and a stand-in minisign, so no build is needed. cp, tee and mv are wrapped so that the Nth write or
# rename fails, for every N until the run succeeds. This script removes nothing.
set -u
cd "$(dirname "$0")/../.."
W=$(mktemp -d); mkdir "$W/fake"
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }

printf '#!/bin/sh\nexit 0\n' > "$W/fake/minisign"
for t in cp tee mv; do
  cat > "$W/fake/$t" <<EOF
#!/bin/sh
if [ -n "\${COUNT:-}" ]; then
  n=\$((\$(cat "\$COUNT") + 1)); echo "\$n" > "\$COUNT"
  if [ "\$n" = "\$FAIL_AT" ]; then
    for last; do :; done
    [ $t = mv ] || printf 'partial' > "\$last"
    [ $t != tee ] || cat >/dev/null
    echo "$t: No space left on device" >&2; exit 1
  fi
fi
exec $(command -v $t) "\$@"
EOF
done
chmod 755 "$W/fake/"*

pkg() { # $1 = version, $2 = size of the second program in bytes
  local s="$W/pkg-$1"; mkdir "$s"
  cp packaging/pkg1/*.sh scripts/node-backup.sh "$s/"
  printf '#!/bin/sh\necho gate %s\n' "$1" > "$s/entropa-gate"
  { printf '#!/bin/sh\necho release %s\n#' "$1"; head -c "$2" /dev/zero | tr '\0' x; echo; } > "$s/entropa-release"
  printf '%s\n' "$1" > "$s/VERSION"; echo '{}' > "$s/MANIFEST.json"
  (cd "$s" && find . -type f ! -name MANIFEST.json | sed 's|^\./||' | xargs sha256sum > "$W/sums-$1" && cp "$W/sums-$1" SHA256SUMS && : > SHA256SUMS.minisig)
}
pkg 1.0.0 10; pkg 2.0.0 10; pkg 3.0.0 10; pkg 4.0.0 500000

run() { (cd "$W/pkg-$1" && PATH="$W/fake:$PATH" sh ./install.sh --minisign-pubkey test --prefix "$2" 2>&1); } # version, prefix
state() { [ -d "$1" ] || return 0; (cd "$1" && find . | LC_ALL=C sort && find . -type f | LC_ALL=C sort | xargs -r sha256sum); }

# $1 = name, $2 = version that fails, rest = versions installed first
every() {
  local name=$1 new=$2; shift 2
  local n=0 wrong="" p before o v
  while [ $n -lt 40 ]; do
    n=$((n + 1)); p="$W/$name-$n"
    for v in "$@"; do run "$v" "$p" >/dev/null || { bad "$name: setup"; return; }; done
    before=$(state "$p")
    echo 0 > "$W/count"
    o=$(COUNT="$W/count" FAIL_AT=$n run "$new" "$p") && break
    [ "$(state "$p")" = "$before" ] || wrong="$wrong $n"
    case $o in *"as they were"*|*"nothing was installed"*) ;; *) wrong="$wrong $n(message)" ;; esac
  done
  [ $n -ge 5 ] || bad "$name: only $((n - 1)) failure points"
  [ -z "$wrong" ] && ok "$name: a failure at each of $((n - 1)) writes and renames leaves the prefix as it was" || bad "$name: changed after failing at:$wrong"
  grep -q "^version $new\$" "$p/share/entropa-gate/install-record" && ok "$name: and with no failure $new is installed" || bad "$name: $new not installed"
}
every fresh 1.0.0
every upgrade 2.0.0 1.0.0
every upgrade-again 3.0.0 1.0.0 2.0.0

# the same with a real limit on file size: the second program does not fit
p="$W/limit"; run 1.0.0 "$p" >/dev/null || bad "limit: setup"; before=$(state "$p")
o=$(cd "$W/pkg-4.0.0" && PATH="$W/fake:$PATH" sh -c "trap '' XFSZ; ulimit -f 200; exec sh ./install.sh --minisign-pubkey test --prefix '$p'" 2>&1) && bad "limit: the install succeeded"
[ "$(state "$p")" = "$before" ] && ok "a program too large to write leaves the prefix as it was" || bad "limit: the prefix changed"
# rollback: from 2.0.0 back to 1.0.0
n=0; wrong=""
while [ $n -lt 40 ]; do
  n=$((n + 1)); p="$W/back-$n"
  run 1.0.0 "$p" >/dev/null && run 2.0.0 "$p" >/dev/null || { bad "rollback: setup"; break; }
  before=$(state "$p")
  echo 0 > "$W/count"
  o=$(COUNT="$W/count" FAIL_AT=$n PATH="$W/fake:$PATH" sh "$p/share/entropa-gate/rollback.sh" 2>&1) && break
  [ "$(state "$p")" = "$before" ] || wrong="$wrong $n"
  case $o in *"as they were"*) ;; *) wrong="$wrong $n(message)" ;; esac
done
[ $n -ge 5 ] || bad "rollback: only $((n - 1)) failure points"
[ -z "$wrong" ] && ok "rollback: a failure at each of $((n - 1)) writes and renames leaves the prefix as it was" || bad "rollback: changed after failing at:$wrong"
grep -q '^version 1.0.0$' "$p/share/entropa-gate/install-record" && ok "rollback: and with no failure 1.0.0 is back" || bad "rollback: 1.0.0 is not back"
echo "work directory: $W"
exit $fail
