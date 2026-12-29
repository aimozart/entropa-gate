#!/usr/bin/env bash
# Every check in scripts/tests is run by something: a workflow or the gate reaches it (by name, outside a comment, directly or
# through another script it reaches), or scripts/tests/BY-HAND.md says who runs it and when. One that is in neither goes stale and
# nobody sees it. One that is in both, or a line for a file that is gone, fails as well.
# Usage: scripts/tests/checks-are-run.sh [ROOT]
set -uo pipefail
cd "${1:-$(dirname "$0")/../..}" || exit 2
python3 -I - <<'PY'
import pathlib, re, sys
tests = sorted(p for p in pathlib.Path('scripts/tests').iterdir() if p.suffix in ('.sh', '.bats'))
scripts = [p for d in ('scripts', 'scripts/ci', 'scripts/tests') for p in pathlib.Path(d).iterdir() if p.is_file() and p.suffix in ('.sh', '.py', '.bats')]
def code(p):
    return '\n'.join(l for l in p.read_text(errors='replace').split('\n') if not l.lstrip().startswith('#'))
def names(text):
    return {p for p in scripts if re.search(r'(?<![\w.-])' + re.escape(p.name) + r'(?![\w-])', text)}
reached, todo = set(), {p for w in pathlib.Path('.github/workflows').glob('*.y*ml') for p in names(code(w))}
while todo:
    p = todo.pop()
    if p not in reached:
        reached.add(p)
        todo |= names(code(p)) - reached
table = pathlib.Path('scripts/tests/BY-HAND.md')
rows, wrong = {}, []
for l in table.read_text().split('\n') if table.is_file() else []:
    m = re.match(r'^\| `([^`]+)` \|(.*)\|$', l)
    if m:
        rows[m.group(1)] = [c.strip() for c in m.group(2).split('|')]
for name, cells in rows.items():
    if len(cells) != 3 or not all(cells):
        wrong.append(f'{name}: the line must say what it needs, who runs it and when')
    if not pathlib.Path('scripts/tests', name).is_file():
        wrong.append(f'{name}: in the table, but there is no such check')
for p in tests:
    if p in reached and p.name in rows:
        wrong.append(f'{p.name}: is run by a workflow, take its line out of the table')
    if p not in reached and p.name not in rows:
        wrong.append(f'{p.name}: no workflow reaches it and scripts/tests/BY-HAND.md does not name it')
for w in wrong:
    print('FAIL', w)
print(f'{len(tests)} checks: {len([p for p in tests if p in reached])} run by a workflow, {len(rows)} by hand, {len(wrong)} wrong')
sys.exit(1 if wrong else 0)
PY
