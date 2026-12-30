#!/usr/bin/env bash
# Two builds can carry one version, so install, upgrade, rollback and the install record name the program by its sha256 too; an
# upgrade says what it replaced, or that it is the very same program; a refused upgrade is called one; after a rollback the share
# folder holds the scripts that belong to the program in place. The packages hold stand-in programs and a stand-in minisign, so no
# build is needed. This script removes nothing.
# Usage: scripts/tests/pkg1-which-build.sh
set -u
cd "$(dirname "$0")/../.."
W=$(mktemp -d); mkdir "$W/fake"
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
yes() { if [ "$1" = 0 ]; then ok "$2"; else bad "$2: ${3:-}"; fi; }
has() { case "$1" in *"$2"*) ok "$3" ;; *) bad "$3: no '$2' in: $1" ;; esac; }
no()  { case "$1" in *"$2"*) bad "$3: '$2' is in: $1" ;; *) ok "$3" ;; esac; }
sum() { sha256sum < "$1" | cut -d' ' -f1; }
short() { sum "$1" | cut -c1-12; }

printf '#!/bin/sh\ncase " $* " in *" wrong "*) exit 1 ;; esac\nexit 0\n' > "$W/fake/minisign"; chmod 755 "$W/fake/minisign"
pkg() { # $1 = name, $2 = version; each has programs and scripts of its own
  local s="$W/$1" f; mkdir "$s"
  cp packaging/pkg1/*.sh scripts/node-backup.sh "$s/"
  for f in uninstall rollback node-backup; do echo "# of $1" >> "$s/$f.sh"; done
  printf '#!/bin/sh\n# %s\nexit 0\n' "$1 gate" > "$s/entropa-gate"; printf '#!/bin/sh\n# %s\nexit 0\n' "$1 release" > "$s/entropa-release"
  chmod 755 "$s/entropa-gate" "$s/entropa-release"
  echo "$2" > "$s/VERSION"; echo '{}' > "$s/MANIFEST.json"
  (cd "$s" && find . -type f ! -name MANIFEST.json | sed 's|^\./||' | xargs sha256sum > "$W/sums" && cp "$W/sums" SHA256SUMS && : > SHA256SUMS.minisig)
}
pkg one 1.0.0; pkg two 1.0.0; pkg three 2.0.0
run() { (cd "$W/$1" && PATH="$W/fake:$PATH" sh "./$2" --minisign-pubkey "${4:-right}" --prefix "$3" 2>&1); } # package, script, prefix, key
P="$W/prefix"; H="$P/share/entropa-gate"; R="$H/install-record"
back() { sh "$H/rollback.sh" 2>&1; }
scripts_of() { # the three installed scripts are those of package $1
  local f; for f in uninstall rollback node-backup; do cmp -s "$H/$f.sh" "$W/$1/$f.sh" || { echo "$f.sh is not that of $1"; return 1; }; done
}
recorded() { [ "$(grep -c '^sha256 ' "$R")" = 1 ] && [ "$(sed -n 's/^sha256 //p' "$R")" = "$(sum "$P/bin/entropa-gate")" ]; }

o=$(run one install.sh "$P" wrong); r=$?
[ $r = 1 ]; yes $? "an install under a wrong key ends with 1" "exit $r"; has "$o" "install refused: " "and is called an install"
o=$(run one install.sh "$P"); yes $? "install" "$o"
has "$o" "installed entropa-gate 1.0.0 into $P/bin (verified: minisign)" "the line starts as before"
has "$o" "sha256 $(short "$W/one/entropa-gate")" "and names the program by its sha256"
no "$o" "replaced" "a first install replaced nothing"
recorded; yes $? "the record holds the whole sha256" "$(cat "$R" 2>/dev/null)"

o=$(run two upgrade.sh "$P" wrong); r=$?
[ $r = 1 ]; yes $? "an upgrade under a wrong key ends with 1" "exit $r"; has "$o" "upgrade refused: " "and is called an upgrade"; no "$o" "install refused" "not an install"
o=$(run two upgrade.sh "$P"); yes $? "upgrade to another build of the same version" "$o"
has "$o" "sha256 $(short "$W/two/entropa-gate")" "it names the new program"
has "$o" "replaced entropa-gate 1.0.0, sha256 $(short "$W/one/entropa-gate")" "and the one it replaced"
no "$o" "already in place" "it is not called the same"
recorded; yes $? "the record holds the new sha256" "$(cat "$R")"
o=$(run two upgrade.sh "$P"); yes $? "the same upgrade again" "$o"
has "$o" "this very program was already in place" "it says that nothing is new"; no "$o" "replaced entropa-gate" "and names no replaced one"

o=$(back); yes $? "rollback" "$o"
has "$o" "rolled back to entropa-gate 1.0.0 (your keys and ledgers were not touched)" "the line starts as before"
has "$o" "sha256 $(short "$W/one/entropa-gate")" "and names the program by its sha256"
cmp -s "$P/bin/entropa-gate" "$W/one/entropa-gate"; yes $? "the first program is back"
recorded; yes $? "the record holds its sha256" "$(cat "$R")"
o=$(scripts_of one); yes $? "the scripts are those of the first package" "$o"
[ ! -e "$H/previous" ]; yes $? "no empty folder of the replaced version is left"

# a script that only the newer package had goes with it
rm_line() { sed "\\|^file $H/$1\$|d" "$R" | tee "$W/record" >/dev/null; cp "$W/record" "$R"; }
mv "$H/node-backup.sh" "$W/taken-out"; rm_line node-backup.sh
o=$(run three upgrade.sh "$P"); yes $? "upgrade from a package without the backup script" "$o"; [ -f "$H/node-backup.sh" ]; yes $? "it brings the script"
o=$(back); yes $? "rollback" "$o"
[ ! -e "$H/node-backup.sh" ] && ! grep -q 'node-backup.sh' "$R"; yes $? "the script the older package did not have is gone, from the record too"

# a script saved at an earlier upgrade is not that of the version saved now: it is not put back, and does not stay behind
mkdir "$H/previous" 2>/dev/null; echo "# older" > "$H/previous/node-backup.sh"
o=$(run three upgrade.sh "$P"); yes $? "upgrade over a script left from an earlier one" "$o"
o=$(back); yes $? "rollback" "$o"
[ ! -e "$H/previous" ] && [ ! -e "$H/node-backup.sh" ]; yes $? "the left script is not put back and not left" "$(ls -R "$H")"

# what an older installer saved holds the programs only: the scripts stay, and that is said
o=$(run three upgrade.sh "$P")
for f in uninstall rollback node-backup; do [ ! -e "$H/previous/$f.sh" ] || mv "$H/previous/$f.sh" "$W/saved-$f"; done
grep -v '\.sh$' "$H/previous/SHA256SUMS" | tee "$W/sums" >/dev/null; cp "$W/sums" "$H/previous/SHA256SUMS"
o=$(back); yes $? "rollback to a version an older installer saved" "$o"
has "$o" "scripts" "it says that the scripts are the newer ones"; o=$(scripts_of three); yes $? "and leaves them" "$o"
recorded; yes $? "the record holds the sha256 of the program" "$(cat "$R")"

o=$(run three upgrade.sh "$P"); echo tampered >> "$H/previous/uninstall.sh"
o=$(back); r=$?; [ $r = 1 ]; yes $? "a saved script that was changed stops a rollback" "exit $r"; has "$o" "rollback refused" "by name"
cmp -s "$P/bin/entropa-gate" "$W/three/entropa-gate"; yes $? "and the program stays"
o=$(sh "$H/uninstall.sh" 2>&1); yes $? "uninstall" "$o"; [ ! -e "$P" ]; yes $? "nothing is left" "$(find "$P" 2>/dev/null | tr '\n' ' ')"

# without sha256sum the weaker mode still installs, and the program has no name but its version
mkdir "$W/tools"; for t in sh sed tr cut id grep sort head find mkdir cp chmod tee mv rm rmdir ln cmp dirname cat; do ln -s "$(command -v $t)" "$W/tools/$t"; done
o=$(cd "$W/one" && PATH="$W/tools" sh ./install.sh --pubkey 00 --prefix "$W/bare" 2>&1); yes $? "install without sha256sum" "$o"; has "$o" "sha256 unknown" "it says that the sha256 is unknown"
echo "work directory: $W"
exit $fail
