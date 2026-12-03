#!/usr/bin/env bash
# Windows build plan step 1: a checkout on Windows (core.autocrlf) must not turn LF into CRLF, or every sha256-pinned data file (word lists,
# dev sets and their manifests, test pins, vectors, corpora) fails its pin, and the shell scripts break. Required: .gitattributes gives every
# text file eol=lf, and no tracked text file holds a CR byte.
set -uo pipefail
cd "$(dirname "$0")/../.."
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
[ -f .gitattributes ] && ok ".gitattributes exists" || bad "no .gitattributes"
# git ls-files --eol: "i/<index eol> w/<worktree eol> attr/<attributes> <path>"; binary files show i/-text
missing="$(git ls-files --eol | awk '$1 != "i/-text" && $1 != "i/none" && $3 !~ /eol=lf/ {print $NF}' | head -5)"
count="$(git ls-files --eol | awk '$1 != "i/-text" && $1 != "i/none" && $3 !~ /eol=lf/' | wc -l)"
[ "$count" -eq 0 ] && ok "every tracked text file has eol=lf" || bad "$count text files without eol=lf (e.g. $(echo $missing))"
crlf="$(git ls-files --eol | awk '$1 == "i/crlf" || $1 == "i/mixed" {print $NF}' | head -5)"
[ -z "$crlf" ] && ok "no tracked text file holds CRLF" || bad "tracked text files with CRLF: $crlf"
exit $fail
