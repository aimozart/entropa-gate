#!/usr/bin/env bash
# The package build with and without its container image, and the password hint. Stand-ins replace cargo (it hands out ready
# binaries), minisign, docker and df, so nothing is built, no container engine is needed and this says nothing about the package
# itself: scripts/tests/pkg1-install.sh does. This script removes nothing.
set -u
cd "$(dirname "$0")/../.."
W=$(mktemp -d "${TMPDIR:-/tmp}/pkg1-no-image.XXXXXX")
fail=0; ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; fail=1; }
mkdir -p "$W/bin" "$W/keys"
stub() { printf '#!/bin/sh\n%s\n' "$2" > "$W/bin/$1"; chmod 755 "$W/bin/$1"; }
stub df 'printf "Avail\n99G\n"'
stub systemd-run 'd="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"; mkdir -p "$d"; for b in entropa-gate entropa-release; do cp "'"$W"'/fake-$b" "$d/$b"; done'
# minisign: -G makes two files, -S makes the file named by -x; a key that says "locked" needs a password
stub minisign 'x=""; s=""; p=""; while [ $# -gt 0 ]; do case "$1" in -x) x=$2; shift ;; -s) s=$2; shift ;; -p) p=$2; shift ;; esac; shift; done
if [ -n "$x" ]; then echo sig > "$x"; else echo key > "$s"; printf "c\nRWtest\n" > "$p"; fi'
stub docker 'echo "$*" >> "'"$W"'/docker.log"; [ ! -e "'"$W"'/docker-broken" ] || exit 1; case "$1" in image) echo 1234 ;; esac'
for b in entropa-gate entropa-release; do
  printf '#!/bin/sh\nout=""; while [ $# -gt 0 ]; do [ "$1" != --out ] || out=$2; shift; done; [ -z "$out" ] || echo made > "$out"; echo "public key: 00"\n' > "$W/fake-$b"; chmod 755 "$W/fake-$b"
done
build() { PATH="$W/bin:$PATH" bash scripts/pkg1-build.sh "$@" 2>&1; }

o=$(build "$W/with"); r=$?
[ $r -eq 0 ] && grep -q '^image tag: ' "$W/with/report.txt" && grep -q '^build ' "$W/docker.log" && ok "1 by default the image is built and named in the report" || bad "1 default build: exit $r: $(echo "$o" | tail -2)"
grep -q 'NOT built' "$W/with/report.txt" 2>/dev/null && bad "2 a report with an image says it was not built" || ok "2 and nothing says it was not"

touch "$W/docker-broken"
build "$W/broken" >/dev/null; r=$?
[ $r -ne 0 ] && [ ! -e "$W/broken/report.txt" ] && ok "3 an image that cannot be built still fails the build" || bad "3 a failed image build: exit $r"

: > "$W/docker.log"
for order in "--no-image $W/without" "$W/without2 --no-image"; do
  d="$W/without"; case "$order" in *without2*) d="$W/without2" ;; esac
  # shellcheck disable=SC2086
  o=$(build $order); r=$?
  [ $r -eq 0 ] && [ -s "$d/report.txt" ] && ls "$d"/entropa-gate-*-linux-x86_64.tar.gz >/dev/null 2>&1 && ok "4 --no-image makes the package and the report ($order)" || bad "4 --no-image: exit $r: $(echo "$o" | tail -2)"
  grep -q '^image: NOT built' "$d/report.txt" 2>/dev/null && ! grep -q '^image tag:\|^image bytes:' "$d/report.txt" && ok "5 the report says that the image was NOT built" || bad "5 the report does not say that there is no image"
done
[ ! -s "$W/docker.log" ] && ok "6 and docker was never called" || bad "6 docker was called: $(head -1 "$W/docker.log")"
o=$(build "$W/typo" --no-imag); r=$?
[ $r -ne 0 ] && [ ! -e "$W/typo" ] && ok "7 an unknown option is refused before anything is written" || bad "7 an unknown option: exit $r"

# the owner's key directory: minisign's own prompt goes where its output goes, so the script says on the terminal that it waits
for f in entropa-release-mldsa.seed entropa-release-minisign.key; do echo x > "$W/keys/$f"; done
printf 'c\nRWtest\n' > "$W/keys/entropa-release-minisign.pub"; echo 'public key: 00' > "$W/keys/public-key-and-id.txt"
if command -v script >/dev/null 2>&1; then
  seen=$(PATH="$W/bin:$PATH" PKG1_KEY_DIR="$W/keys" script -qec "bash scripts/pkg1-build.sh --no-image $W/pw > $W/pw.log 2>&1" /dev/null < /dev/null)
  [ "$(echo "$seen" | grep -c 'password')" = 2 ] && ok "8 the terminal says twice that a password is waited for, with all output in a log" || bad "8 on the terminal: '$(echo "$seen" | head -2)'"
else bad "8 no 'script' program to give the test a terminal"; fi
o=$(PKG1_KEY_DIR="$W/keys" build --no-image "$W/notty" < /dev/null); r=$?
[ $r -eq 0 ] && ok "9 without a terminal the build goes on" || bad "9 without a terminal: exit $r"

# a rehearsal without the image is not a complete one, and says so
grep -q -- '--no-image' scripts/release-rehearsal.sh && grep -q 'NOT COMPLETE' scripts/release-rehearsal.sh && ok "10 the rehearsal knows a package without an image is not complete" || bad "10 the rehearsal does not know --no-image"

# how the install test suite ends: its own last lines, run with each outcome
sed -n '/^# the end$/,$p' scripts/tests/pkg1-install.sh > "$W/end.sh"
for c in "0::0:ALL OK" "0:1:3:NOT COMPLETE: the container tests were not run" "1::1:SOME FAILED" "1:1:1:SOME FAILED"; do
  IFS=: read -r f n want words <<<"$c"
  o=$(fail=$f noimg=$n bash "$W/end.sh"); r=$?
  [ -s "$W/end.sh" ] && [ $r = "$want" ] && [ "$(echo "$o" | tail -1)" = "$words" ] && ok "11 the install tests end with $want, '$words'" || bad "11 failed=$f without-image=${n:-0}: exit $r, '$(echo "$o" | tail -1)'"
done
# what the rehearsal makes of that: the real script in a small tree where the build and the install tests are stand-ins
T="$W/tree"; mkdir -p "$T/scripts/tests"; cp scripts/release-rehearsal.sh "$T/scripts/"
cat > "$T/scripts/pkg1-build.sh" <<'B'
#!/bin/sh
for d in "$@"; do :; done
mkdir -p "$d/pubkeys"; echo "tarball reproducible: yes" > "$d/report.txt"; echo x > "$d/entropa-gate-0-linux-x86_64.tar.gz"; echo x > "$d/pubkeys/minisign.pub.line"; echo x > "$d/pubkeys/mldsa.pub.hex"
B
printf '#!/bin/sh\necho "ok   one"\nexit "$(cat "%s/suite-exit")"\n' "$W" > "$T/scripts/tests/pkg1-install.sh"; chmod 755 "$T"/scripts/*.sh "$T"/scripts/tests/*.sh
(cd "$T" && git init -q . && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m t)
stub git 'case "$1" in clone) echo "went on" >&2; exit 9 ;; *) exec "'"$(command -v git)"'" "$@" ;; esac'
i=0
for c in "3:--no-image:goes on" "0:--no-image:stops" "1:--no-image:stops" "3::stops" "1::stops" "0::goes on"; do
  IFS=: read -r e opt want <<<"$c"; i=$((i + 1)); echo "$e" > "$W/suite-exit"
  # shellcheck disable=SC2086
  o=$(cd "$T" && PATH="$W/bin:$PATH" bash scripts/release-rehearsal.sh --out "$W/reh$i" $opt 2>&1)
  got=stops; case "$o" in *"went on"*) got="goes on" ;; esac
  [ "$got" = "$want" ] && ok "12 install tests ending with $e ${opt:-with an image}: the rehearsal $want" || bad "12 install tests ending with $e ${opt:-with an image}: the rehearsal $got: $(echo "$o" | tail -1)"
done
echo "work directory: $W"
exit $fail
