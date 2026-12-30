#!/usr/bin/env bash
# Upgrade, rollback and uninstall of the Linux package, in throwaway prefixes under PKGU_WORK, as an ordinary user. No
# container and no download. The two packages are assembled here from a release build, with a TEST key made at run time;
# the second one differs from the first by one appended line in each binary. This script removes nothing.
set -u
cd "$(dirname "$0")/../.."
BIN="${PKGU_BIN:-${CARGO_TARGET_DIR:-target}/release}"
# built now, unless a folder with both programs is named: what lies in the build folder may be of another commit
[ -n "${PKGU_BIN:-}" ] || cargo build --release --locked -p entropa-gate -p entropa-release || { echo "FAIL the programs do not build"; exit 1; }
echo "programs under test: $BIN ($(sha256sum "$BIN/entropa-gate" "$BIN/entropa-release" 2>/dev/null | cut -c1-16 | tr '\n' ' '))"
WORK="${PKGU_WORK:-$(mktemp -d)}"
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
[ -x "$BIN/entropa-gate" ] && [ -x "$BIN/entropa-release" ] || { bad "no entropa-gate and entropa-release in $BIN"; exit 1; }
KEY="$WORK/test.seed"
PUB=$("$BIN/entropa-release" keygen --out "$KEY" | sed -n 's/^public key: //p')
[ -n "$PUB" ] || { bad "no test key"; exit 1; }

assemble() { # $1 = version, $2 = text appended to the binaries (may be empty)
  local s="$WORK/pkg-$1"; mkdir -p "$s"
  cp "$BIN/entropa-gate" "$BIN/entropa-release" packaging/pkg1/*.sh packaging/pkg1/README.txt LICENSE "$s/"
  [ "$1" = 0.9.0 ] || cp scripts/node-backup.sh "$s/" # 0.9.0 is the package without it
  [ -z "$2" ] || { echo "$2" >> "$s/entropa-gate"; echo "$2" >> "$s/entropa-release"; }
  printf '%s\n' "$1" > "$s/VERSION"
  "$BIN/entropa-release" sbom --lock Cargo.lock --product entropa-gate --version "$1" --out "$s/SBOM.cdx.json" >/dev/null &&
  (cd "$s" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > "$WORK/sums-$1" && cp "$WORK/sums-$1" SHA256SUMS) &&
  "$BIN/entropa-release" sign --dir "$s" --product entropa-gate --version "$1" --sbom "$s/SBOM.cdx.json" --key "$KEY" --out "$s/MANIFEST.json" >/dev/null
}
assemble 1.0.0 "" && assemble 2.0.0 "second build" && assemble 0.9.0 "" || { bad "could not assemble the packages"; exit 1; }
V1="$WORK/pkg-1.0.0"; V2="$WORK/pkg-2.0.0"
run() { (cd "$1" && sh "./$2" --pubkey "$PUB" --prefix "$3" 2>&1); } # $1 package, $2 script, $3 prefix
files() { (cd "$1" && find . -mindepth 1 | LC_ALL=C sort); }
keep() { (cd "$1" && find . -type f | LC_ALL=C sort | xargs sha256sum); }

P="$WORK/prefix"; S="$P/share/entropa-gate"; N="$WORK/node"; G="$P/bin/entropa-gate"
REQ='{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"run-1","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}'
record() { printf '%s' "$REQ" | "$G" record --dir "$N" >/dev/null 2>&1; }

o=$(run "$V2" upgrade.sh "$WORK/empty-prefix"); r=$?
[ $r -ne 0 ] && [ ! -e "$WORK/empty-prefix" ] && ok "upgrade is refused where nothing is installed" || bad "upgrade with nothing installed: exit $r"
o=$(run "$WORK/pkg-0.9.0" install.sh "$WORK/no-backup-script"); r=$?
[ $r -ne 0 ] && [ ! -e "$WORK/no-backup-script" ] && case "$o" in *node-backup.sh*) true ;; *) false ;; esac && ok "a package without the backup script is incomplete" || bad "a package without the backup script: exit $r"
o=$(run "$V1" install.sh "$P") && ok "install 1.0.0" || bad "install: $o"
case "$o" in *"next: entropa-gate init --dir DIR"*) ok "a first install says how to go on" ;; *) bad "a first install does not say how to go on" ;; esac
"$G" init --dir "$N" >/dev/null 2>&1 && record && ok "the installed program runs" || bad "the installed program does not run"
o=$(sh "$S/rollback.sh" 2>&1) && bad "rollback with no earlier version succeeded" || ok "rollback is refused with no earlier version"
before=$(keep "$N")
# the installed backup script: a backup, and the node back from it
backup() { (PATH="$P/bin:$PATH" sh "$S/node-backup.sh" "$@" 2>&1); }
o=$(backup backup "$N" "$WORK/node.tar") && sum=$(echo "$o" | sed -n 's/^sha256: //p') && [ -n "$sum" ] && ok "the installed script backs the node up" || bad "backup with the installed script: $o"
o=$(backup restore "$WORK/node.tar" "$WORK/back" --sha256 "${sum:-none}") && "$G" verify --dir "$WORK/back/node" >/dev/null 2>&1 && ok "and restores it" || bad "restore with the installed script: $o"

o=$(run "$V2" upgrade.sh "$P") && ok "upgrade to 2.0.0" || bad "upgrade: $o"
case "$o" in *"next: entropa-gate init"*) bad "an upgrade tells the owner to make a new node" ;; *) ok "an upgrade does not speak of init" ;; esac
cmp -s "$G" "$V2/entropa-gate" && ok "upgrade installed the new binary" || bad "the binary is not the new one"
[ "$(keep "$N")" = "$before" ] && ok "upgrade left keys and ledger byte for byte" || bad "upgrade changed the node directory"
record && "$G" verify --dir "$N" >/dev/null 2>&1 && ok "the new version appends to and verifies the same ledger" || bad "the new version cannot use the ledger"
o=$(run "$V2" upgrade.sh "$P") && ok "repeating the upgrade is accepted" || bad "repeat: $o"

mid=$(keep "$N")
# without the program on PATH the installed copy takes the one that was installed with it; a PATH of the tools it needs only
mkdir -p "$WORK/tools"; for t in sh sed mktemp mkdir cp tar grep cut sha256sum mv rm dirname cat env; do ln -sf "$(command -v $t)" "$WORK/tools/$t"; done
lone() { (unset GATE; PATH="$WORK/tools" sh "$1" backup "$N" "$2" 2>&1); }
o=$(lone "$S/node-backup.sh" "$WORK/lone.tar"); r=$?
[ $r -eq 0 ] && [ -s "$WORK/lone.tar" ] && ok "the installed backup script finds the program installed beside it" || bad "backup without the program on PATH: exit $r: $o"
mkdir -p "$WORK/elsewhere"; cp scripts/node-backup.sh "$WORK/elsewhere/"
o=$(lone "$WORK/elsewhere/node-backup.sh" "$WORK/none.tar"); r=$?
[ $r -eq 1 ] && [ ! -e "$WORK/none.tar" ] && case "$o" in *"entropa-gate was not found"*GATE=*) true ;; *) false ;; esac && ok "without a program it says so and how to name it" || bad "backup without any program: exit $r: $o"
o=$(GATE="$WORK/not-there" sh "$S/node-backup.sh" backup "$N" "$WORK/none.tar" 2>&1); r=$?
[ $r -eq 1 ] && case "$o" in *"not-there was not found"*) true ;; *) false ;; esac && ok "a program named wrongly is not replaced by another" || bad "a wrong GATE: exit $r: $o"
o=$(sh "$S/rollback.sh" 2>&1) && ok "rollback" || bad "rollback: $o"
cmp -s "$G" "$V1/entropa-gate" && cmp -s "$P/bin/entropa-release" "$V1/entropa-release" && ok "rollback restored the old binaries" || bad "the old binaries are not back"
[ "$(keep "$N")" = "$mid" ] && ok "rollback left keys and ledger byte for byte" || bad "rollback changed the node directory"
[ -x "$S/node-backup.sh" ] && ok "rollback leaves the backup script" || bad "the backup script is gone after a rollback"
grep -q '^version 1.0.0$' "$S/install-record" && ok "the record names 1.0.0 again" || bad "the record does not name 1.0.0"
record && "$G" verify --dir "$N" >/dev/null 2>&1 && ok "the old version still verifies the ledger" || bad "the old version cannot use the ledger"

o=$(run "$V2" upgrade.sh "$P") || bad "second upgrade: $o"
echo tampered >> "$S/previous/entropa-gate" 2>/dev/null
o=$(sh "$S/rollback.sh" 2>&1) && bad "rollback used an altered saved binary" || ok "rollback refuses an altered saved binary"
cmp -s "$G" "$V2/entropa-gate" && ok "and leaves the installed one" || bad "the installed binary changed"

# files the installer did not put there
for f in "$P/bin/mine" "$S/mine" "$S/previous/mine" "$P/mine"; do mkdir -p "$(dirname "$f")"; echo mine > "$f"; done
end=$(keep "$N")
o=$(sh "$S/uninstall.sh" 2>&1) && ok "uninstall" || bad "uninstall: $o"
left=$(cd "$P" && find . -type f | LC_ALL=C sort | tr '\n' ' ')
[ "$left" = "./bin/mine ./mine ./share/entropa-gate/mine ./share/entropa-gate/previous/mine " ] && ok "uninstall removed exactly what was installed" || bad "left after uninstall: $left"
[ "$(keep "$N")" = "$end" ] && ok "uninstall left keys and ledger" || bad "uninstall changed the node directory"

Q="$WORK/prefix-clean"
run "$V1" install.sh "$Q" >/dev/null && run "$V2" upgrade.sh "$Q" >/dev/null && sh "$Q/share/entropa-gate/uninstall.sh" >/dev/null 2>&1
[ ! -e "$Q" ] && ok "install, upgrade, uninstall leaves no prefix behind" || bad "left: $(files "$Q" 2>/dev/null | tr '\n' ' ')"
echo "work directory: $WORK"
exit $fail
