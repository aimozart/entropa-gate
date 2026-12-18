#!/usr/bin/env bash
# Served pages never turn text into markup: no innerHTML, outerHTML, insertAdjacentHTML, document.write or
# dangerouslySetInnerHTML, no inline event-handler attributes (on...="..."), no javascript: URLs. Data reaches a page
# only as text (textContent) or through attribute setters, and handlers are added in script. Covered: every tracked page,
# script and style source (html, js, mjs, ts, tsx) and the Rust sources that write HTML; not covered: the vendored,
# minified admin bundle (admin-ui/dist/assets, built from admin-ui/src, which is covered) and test fixtures.
set -uo pipefail
cd "$(dirname "$0")/../.."
files=$(git ls-files '*.html' '*.js' '*.mjs' '*.ts' '*.tsx' 'crates/api/src/*.rs' \
  | grep -vE '^admin-ui/dist/assets/|/tests/|/fixtures/|/fuzz/' || true)
sinks='innerHTML|outerHTML|insertAdjacentHTML|document\.write[ln]*[[:space:]]*\(|dangerouslySetInnerHTML'
handler='(^|[[:space:]])on[a-z]{3,}[[:space:]]*=[[:space:]]*\\?["'"'"']'
jsurl='javascript:'
bad=""
for f in $files; do
  hits=$(grep -nE "$sinks|$handler|$jsurl" "$f" || true)
  [ -n "$hits" ] && bad="$bad$(printf '%s\n' "$hits" | sed "s|^|$f:|" | cut -c1-200)
"
done
if [ -n "$bad" ]; then echo "FAIL served-pages-safe: text can become markup or script:"; printf '%s' "$bad"; exit 1; fi
echo "ok served-pages-safe ($(printf '%s\n' "$files" | grep -c .) files)"
