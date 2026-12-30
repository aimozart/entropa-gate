#!/bin/sh
# Entropa Gate installer. No network, no root needed, never touches keys or ledgers. It VERIFIES BEFORE IT COPIES anything.
#   sh ./install.sh --minisign-pubkey KEY [--prefix DIR] [--allow-root]     (preferred: an independent verifier)
#   a package older than the installed version is refused unless --allow-downgrade is given
#   sh ./install.sh --pubkey HEX        [--prefix DIR] [--allow-root]     (weaker: the verifier shipped in this tarball)
# The public key must come from a SECOND channel (the release page you reached separately), never from this tarball.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix="${HOME:-}/.local"; allow_root=0; older=0; ms_key=""; ml_key=""
word=install; [ "${ENTROPA_GATE_UPGRADE:-}" != 1 ] || word=upgrade
die() { echo "$word refused: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; prefix=$2; shift 2 ;;
    --minisign-pubkey) [ $# -ge 2 ] || die "--minisign-pubkey needs a key"; ms_key=$2; shift 2 ;;
    --pubkey) [ $# -ge 2 ] || die "--pubkey needs a key"; ml_key=$2; shift 2 ;;
    --allow-root) allow_root=1; shift ;;
    --allow-downgrade) older=1; shift ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ "$(id -u)" != 0 ] || [ "$allow_root" = 1 ] || die "this is running as root; use an ordinary user account, or pass --allow-root if you really mean it"
case "$prefix" in /*) ;; *) die "the prefix must be an absolute path (HOME is not set?)" ;; esac
case "$prefix" in *"
"*) die "the prefix must not hold a newline" ;; esac
[ -n "$ms_key$ml_key" ] || die "no trust anchor: pass --minisign-pubkey KEY (preferred) or --pubkey HEX, taken from a second channel and not from this tarball"
cd "$here"
for f in entropa-gate entropa-release install.sh uninstall.sh upgrade.sh rollback.sh node-backup.sh VERSION MANIFEST.json SHA256SUMS; do [ -f "$f" ] || die "the package is incomplete: $f is missing"; done

# 1. verify, with the strongest verifier available. Nothing has been written yet.
mode=""
if [ -n "$ms_key" ]; then
  command -v minisign >/dev/null 2>&1 || { [ -n "$ml_key" ] || die "minisign is not installed (install it, or pass --pubkey for the weaker mode)"; }
fi
if [ -n "$ms_key" ] && command -v minisign >/dev/null 2>&1; then
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is not installed"
  [ -f SHA256SUMS.minisig ] || die "SHA256SUMS.minisig is missing"
  minisign -V -P "$ms_key" -x SHA256SUMS.minisig -m SHA256SUMS >/dev/null 2>&1 || die "the signature of SHA256SUMS does not verify under the given minisign key"
  sha256sum -c SHA256SUMS --quiet >/dev/null 2>&1 || die "a file does not match SHA256SUMS"
  listed=$(sed 's/^[0-9a-f]*  //' SHA256SUMS | LC_ALL=C sort)
  present=$(find . -type f | sed 's|^\./||' | grep -v -x -e SHA256SUMS -e SHA256SUMS.minisig -e MANIFEST.json | LC_ALL=C sort)
  [ "$listed" = "$present" ] || die "the set of files differs from SHA256SUMS (a file is missing or an extra file is present)"
  mode="minisign"
else
  [ -n "$ml_key" ] || die "no usable verifier"
  ./entropa-release verify --dir . --manifest MANIFEST.json --pubkey "$ml_key" >/dev/null 2>&1 || die "the manifest does not verify under the given ML-DSA key"
  mode="ml-dsa"
fi
version=$(head -1 VERSION | tr -cd '0-9A-Za-z._+-' | cut -c1-40)
[ -n "$version" ] || die "the VERSION file is empty"
if [ "$mode" = minisign ]; then
  echo "verification mode: minisign (an independent verifier; SHA256SUMS signed under the key you gave)"
else
  echo "verification mode: ML-DSA manifest checked by the verifier shipped in this same tarball"
  echo "WARNING: an attacker who replaced this tarball could have replaced that verifier too. This mode catches accidents, not a hostile download. For that, use minisign, or build entropa-release from source."
fi
if command -v sha256sum >/dev/null 2>&1; then fp=$(printf '%s' "${ms_key:-$ml_key}" | sha256sum | cut -c1-16); echo "key fingerprint (first 16 hex of the sha256 of the key text you gave): $fp"; fi
echo "not checked: that the code is safe or reviewed; that the build reproduces on your machine; that the public key you gave is the genuine one (compare it with the key published on a second channel)."

# an older package over a newer install is refused: the version was verified above, and nothing is written yet
# in version order a candidate (1.0.0-rc.1) comes before its release: '~' sorts before the end of the text
key() { printf '%s\n' "$1" | sed 's/-/~/'; }
installed=""
[ ! -f "$prefix/share/entropa-gate/install-record" ] || installed=$(sed -n 's/^version //p' "$prefix/share/entropa-gate/install-record" | head -1)
if [ "$older" = 0 ] && [ -n "$installed" ] && [ "$version" != "$installed" ] &&
   [ "$( { key "$version"; key "$installed"; } | LC_ALL=C sort -V | head -1)" = "$(key "$version")" ]; then
  die "this package ($version) is older than the installed version ($installed); pass --allow-downgrade if you mean to go back, or use rollback.sh"
fi

# two builds can carry one version: the program is named by its sha256 too
sum() { if command -v sha256sum >/dev/null 2>&1; then h=$(sha256sum < "$1") && echo "${h%% *}"; else echo unknown; fi; }
short() { printf '%s\n' "$1" | cut -c1-12; }
new=$(sum entropa-gate); old=""
[ -z "$installed" ] || [ ! -f "$prefix/bin/entropa-gate" ] || old=$(sum "$prefix/bin/entropa-gate")

# 2. install, only under the prefix. Every file is first written next to its place. They are renamed into place only when
# all of them were written, in the order below and the record last; a failure leaves what was installed as it was.
staged=""; moved=""; new_dirs=""
lines() { printf '%s\n' "$1" | sed '/^$/d'; }
cleanup() {
  rc=$?; [ $rc -ne 0 ] || exit 0
  trap - EXIT; set +e
  # put back what was already renamed, then remove what this run wrote
  lines "$moved" | { lost=0; while IFS= read -r p; do if [ -e "$p.old.$$" ]; then mv -f "$p.old.$$" "$p" || lost=1; else rm -f "$p" || lost=1; fi; done; exit $lost; }
  lost=$?
  lines "$staged" | while IFS= read -r p; do rm -f "$p.new.$$"; [ "$lost" != 0 ] || rm -f "$p.old.$$"; done
  lines "$new_dirs" | sed '1!G;h;$!d' | while IFS= read -r d; do rmdir "$d" 2>/dev/null; done
  if [ "$lost" != 0 ]; then echo "install failed and not every earlier file could be put back: copies are under $prefix with names ending .old.$$" >&2
  elif [ -n "$installed" ]; then echo "install failed; the installed files are as they were" >&2
  else echo "install failed; nothing was installed" >&2; fi
  exit $rc
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
share="$prefix/share/entropa-gate"; record="$share/install-record"
old_dirs=""
[ -f "$record" ] && old_dirs=$(sed -n 's/^dir //p' "$record")
for d in "$prefix" "$prefix/bin" "$prefix/share" "$share"; do
  if [ ! -d "$d" ]; then mkdir "$d"; new_dirs="$new_dirs
$d"; fi
done
prev="$share/previous"; saved=""
stage() { [ ! -d "$1" ] || die "$1 is a directory"; staged="$staged
$1"; } # one path to a line: a prefix with spaces must never split into other paths
put() { stage "$2"; cp "$1" "$2.new.$$"; chmod "$3" "$2.new.$$"; } # $1 source, $2 destination, $3 mode
text() { stage "$2"; printf '%s\n' "$1" | tee "$2.new.$$" >/dev/null; } # $1 content, $2 destination
# an earlier install with different binaries is saved first, with the scripts that came with it, so that rollback.sh can put it back
if [ -f "$record" ] && [ -f "$prefix/bin/entropa-gate" ] && [ -f "$prefix/bin/entropa-release" ] &&
   { ! cmp -s entropa-gate "$prefix/bin/entropa-gate" || ! cmp -s entropa-release "$prefix/bin/entropa-release"; }; then
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is not installed (needed to save the installed version)"
  if [ ! -d "$prev" ]; then mkdir "$prev"; new_dirs="$new_dirs
$prev"; fi
  put "$prefix/bin/entropa-gate" "$prev/entropa-gate" 755
  put "$prefix/bin/entropa-release" "$prev/entropa-release" 755
  text "$installed" "$prev/VERSION"
  came=""
  for f in uninstall.sh rollback.sh node-backup.sh; do if [ -f "$share/$f" ]; then put "$share/$f" "$prev/$f" 755; came="$came $f"; fi; done
  sums=$(cd "$prev" && for f in entropa-gate entropa-release VERSION $came; do h=$(sha256sum < "$f.new.$$") || exit 1; echo "${h%% *}  $f"; done)
  text "$sums" "$prev/SHA256SUMS"
  saved=1
fi
[ ! -f "$prev/SHA256SUMS" ] || saved=1
put entropa-gate "$prefix/bin/entropa-gate" 755
put entropa-release "$prefix/bin/entropa-release" 755
put uninstall.sh "$share/uninstall.sh" 755
put rollback.sh "$share/rollback.sh" 755
put node-backup.sh "$share/node-backup.sh" 755
body=$(
  echo "entropa-gate install record v1"
  echo "prefix $prefix"
  echo "version $version"
  echo "sha256 $new"
  echo "mode $mode"
  echo "file $prefix/bin/entropa-gate"
  echo "file $prefix/bin/entropa-release"
  echo "file $share/uninstall.sh"
  echo "file $share/rollback.sh"
  echo "file $share/node-backup.sh"
  if [ -n "$saved" ]; then for f in entropa-gate entropa-release VERSION SHA256SUMS uninstall.sh rollback.sh node-backup.sh; do
    if [ -f "$prev/$f" ] || [ -f "$prev/$f.new.$$" ]; then echo "file $prev/$f"; fi; done; fi
  { printf '%s\n' "$old_dirs"; printf '%s\n' "$new_dirs"; } | sed '/^$/d' | LC_ALL=C sort -u | sed 's/^/dir /'
)
text "$body" "$record"

# everything is written: rename into place, keeping each replaced file until all of them are in
set -f; oifs=$IFS; IFS='
'
for p in $staged; do
  [ ! -e "$p" ] || ln "$p" "$p.old.$$" 2>/dev/null || cp -p "$p" "$p.old.$$"
  mv -f "$p.new.$$" "$p"
  moved="$moved
$p"
done
trap - EXIT
for p in $staged; do rm -f "$p.old.$$"; done
IFS=$oifs; set +f
echo "installed entropa-gate $version into $prefix/bin (verified: $mode), sha256 $(short "$new")"
if [ -z "$old" ]; then :
elif [ "$old" = unknown ]; then echo "it replaced entropa-gate $installed, sha256 unknown"
elif [ "$old" = "$new" ]; then echo "this very program was already in place"
else echo "it replaced entropa-gate $installed, sha256 $(short "$old")"; fi
case ":${PATH:-}:" in *":$prefix/bin:"*) ;; *) echo "$prefix/bin is not on your PATH. Add this line to your shell profile (this installer never edits it):"; echo "  export PATH=\"$prefix/bin:\$PATH\"" ;; esac
echo "uninstall: sh $share/uninstall.sh   (the installed copy; it removes only what this installer installed, never your keys or ledgers)"
echo "back up a node: sh $share/node-backup.sh backup DIR ARCHIVE   (the archive holds the private key)"
[ -n "$installed" ] || echo "next: entropa-gate init --dir DIR   (the keys are created there, by you, not by this installer)"
