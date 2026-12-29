#!/usr/bin/env bash
# The installer and uninstaller under odd prefixes and failed installs, with stand-in programs: no build is needed.
set -u
cd "$(dirname "$0")/../.."
W=$(mktemp -d)
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
P="$W/pkg"; mkdir -p "$P"
cp packaging/pkg1/*.sh "$P/"
for f in entropa-gate entropa-release; do printf '#!/bin/sh\nexit 0\n' > "$P/$f"; chmod 755 "$P/$f"; done
echo 1.0 > "$P/VERSION"; : > "$P/MANIFEST.json"; : > "$P/SHA256SUMS"
ins() { sh "$P/install.sh" --pubkey ab --prefix "$1" >/dev/null 2>&1; }
# an install that fails half way: its share directory cannot be written
broken() { mkdir -p "$1/share/entropa-gate" && chmod 500 "$1/share/entropa-gate"; ins "$1"; local rc=$?; chmod 700 "$1/share/entropa-gate"; return $rc; }

[ "$(id -u)" != 0 ] || { bad "run as an ordinary user: the failed installs are made with a directory mode"; exit 1; }

echo "== a failed install removes what it created and nothing else"
broken "$W/plain" && bad "setup: the install did not fail" || ok "the install fails"
[ -z "$(find "$W/plain" -type f)" ] && ok "no file of the failed install is left" || bad "left: $(cd "$W/plain" && find . -type f | tr '\n' ' ')"
mkdir -p "$W/sp" && echo mine > "$W/sp/keep"
(cd "$W" && broken "$W/sp/keep sake") && bad "setup: the install did not fail" || ok "the install fails under a prefix with a space"
[ "$(cat "$W/sp/keep" 2>/dev/null)" = mine ] && ok "a file beside the prefix is untouched" || bad "a file that is not the installer's was removed"
[ -z "$(find "$W/sp/keep sake" -type f)" ] && ok "no file of it is left there" || bad "files left under the prefix with a space"

echo "== uninstall under a prefix with a space"
mkdir -p "$W/my home"; ins "$W/my home/.local" || bad "setup"
sh "$W/my home/.local/share/entropa-gate/uninstall.sh" >/dev/null 2>&1 || bad "uninstall failed"
[ ! -e "$W/my home/.local" ] && ok "nothing the install made is left" || bad "left: $(cd "$W/my home" && find . | tr '\n' ' ')"

echo "== a prefix holding a newline"
p="$W/nl/one
two"; mkdir -p "$W/nl"
ins "$p" && bad "installed under a prefix with a newline, which the install record cannot hold" || ok "a prefix with a newline is refused"
[ -z "$(find "$W/nl" -type f)" ] && ok "nothing was written" || bad "files were written"
echo "== upgrade then rollback under a prefix holding pattern characters"
P2="$W/pkg2"; cp -r "$P" "$P2"; echo 2.0 > "$P2/VERSION"
for f in entropa-gate entropa-release; do echo "# 2.0" >> "$P2/$f"; done
p="$W/y[/.local"; mkdir -p "$W/y["
ins "$p" || bad "setup"
sh "$P2/upgrade.sh" --pubkey ab --prefix "$p" >/dev/null 2>&1 || bad "setup: upgrade failed"
sh "$p/share/entropa-gate/rollback.sh" >/dev/null 2>&1 && ok "rollback succeeds" || bad "rollback failed part way"
grep -qx 'version 1.0' "$p/share/entropa-gate/install-record" && ok "the record names the restored version" || bad "the record still names the other version"
echo "work directory: $W"
exit $fail
