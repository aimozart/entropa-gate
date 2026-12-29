#!/usr/bin/env bash
# The installer and uninstaller under odd prefixes and failed installs, with stand-in programs: no build is needed.
set -u
cd "$(dirname "$0")/../.."
W=$(mktemp -d)
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
P="$W/pkg"; mkdir -p "$P"
cp packaging/pkg1/*.sh scripts/node-backup.sh "$P/"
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
echo "== uninstall refuses a record that points out of the prefix through '..'"
for kind in file dir; do
  p="$W/dd-$kind/pre"; mkdir -p "$W/dd-$kind"; ins "$p" || bad "setup"
  rec="$p/share/entropa-gate/install-record"
  mkdir -p "$W/dd-$kind/other"; echo mine > "$W/dd-$kind/victim"
  [ $kind = file ] && echo "file $p/../victim" >> "$rec" || echo "dir $p/../other" >> "$rec"
  sh "$p/share/entropa-gate/uninstall.sh" >/dev/null 2>&1 && bad "uninstall ran on a $kind line holding '..'" || ok "uninstall refuses a $kind line holding '..'"
  [ -f "$W/dd-$kind/victim" ] && [ -d "$W/dd-$kind/other" ] && ok "nothing outside the prefix is removed" || bad "something outside the prefix was removed"
  [ -x "$p/bin/entropa-gate" ] && ok "and nothing inside it either" || bad "the refused uninstall removed files"
done
p="$W/dots/a..b/.local"; mkdir -p "$W/dots/a..b"; ins "$p" || bad "setup"
sh "$p/share/entropa-gate/uninstall.sh" >/dev/null 2>&1 && [ ! -e "$p" ] && ok "a name that only holds two dots is still uninstalled" || bad "a name holding two dots was refused"

echo "== upgrade to an older package"
ver() { d="$W/v-$1"; [ -d "$d" ] || { cp -r "$P" "$d"; echo "$1" > "$d/VERSION"; for f in entropa-gate entropa-release; do echo "# $1" >> "$d/$f"; done; }; echo "$d"; }
up() { sh "$(ver "$1")/upgrade.sh" --pubkey ab --prefix "$2" "${@:3}" 2>&1; }
now() { sed -n 's/^version //p' "$1/share/entropa-gate/install-record"; }
p="$W/dg"; sh "$(ver 1.9.0)/install.sh" --pubkey ab --prefix "$p" >/dev/null 2>&1 || bad "setup"
up 1.10.0 "$p" >/dev/null && [ "$(now "$p")" = 1.10.0 ] && ok "a normal upgrade works (1.9.0 to 1.10.0)" || bad "a normal upgrade was refused"
up 1.10.0 "$p" >/dev/null && ok "the same version again is accepted" || bad "the same version was refused"
o=$(up 1.9.0 "$p") && bad "an older package was installed by upgrade" || ok "an older package is refused"
case "$o" in *"older than the installed"*--allow-downgrade*) ok "the message says why and how to go on" ;; *) bad "unclear message: $o" ;; esac
[ "$(now "$p")" = 1.10.0 ] && ok "nothing changed" || bad "the version changed"
up 1.9.0 "$p" --allow-downgrade >/dev/null && [ "$(now "$p")" = 1.9.0 ] && ok "--allow-downgrade installs it" || bad "--allow-downgrade did not work"
up 2.0.0-rc.1 "$p" >/dev/null && up 2.0.0 "$p" >/dev/null && [ "$(now "$p")" = 2.0.0 ] && ok "a release follows its release candidate" || bad "the release after a candidate was refused"
up 2.0.0-rc.1 "$p" >/dev/null && bad "a candidate replaced its release" || ok "a candidate does not replace its release"
echo "== install.sh over an existing install with an older package"
inst() { sh "$(ver "$1")/install.sh" --pubkey ab --prefix "$2" "${@:3}" 2>&1; }
p="$W/dg-install"; inst 1.10.0 "$p" >/dev/null || bad "setup"
o=$(inst 1.9.0 "$p") && bad "install.sh put an older package over a newer one" || ok "install.sh refuses an older package"
case "$o" in *"older than the installed"*--allow-downgrade*) ok "the message says why and how to go on" ;; *) bad "unclear message: $o" ;; esac
[ "$(now "$p")" = 1.10.0 ] && [ ! -e "$p/share/entropa-gate/previous" ] && ok "nothing was written" || bad "the refused install changed the prefix"
inst 1.11.0 "$p" >/dev/null && [ "$(now "$p")" = 1.11.0 ] && ok "a newer package installs over it" || bad "a newer package was refused"
inst 1.9.0 "$p" --allow-downgrade >/dev/null && [ "$(now "$p")" = 1.9.0 ] && ok "--allow-downgrade installs the older one" || bad "--allow-downgrade did not work"
echo "work directory: $W"
exit $fail
