#!/usr/bin/env bash
# Every check in scripts/tests is run by something: a workflow or the gate reaches it (its name is a
# command that is run, directly or by another script that is reached; a mention in a comment, a title, an echo, an argument or a
# here-document does not count), or scripts/tests/BY-HAND.md says who runs it and when. One that is in neither goes stale and
# nobody sees it. One that is in both, or a line for a file that is gone, fails as well.
# A failure must count: "continue-on-error" in any workflow fails, whatever its value, and so does "|| true", "|| :" or "|| exit 0" on
# a line that runs a check or a script that is reached.
# Limits: a command that never comes to run (behind "if false", say) counts, and one whose name is put together at run time does not.
# This guard finds an oversight, not somebody who wants to hide a failure, and the list of ways it does not see is not complete: for
# example "|| echo", "|| /bin/true", "; true", "! X", "X &", "X --help", "bash -n X", a pipe without pipefail, "set +e", a condition that
# is never true, a step with its own shell.
# Usage: scripts/tests/checks-are-run.sh [ROOT]
set -uo pipefail
cd "${1:-$(dirname "$0")/../..}" || exit 2
python3 -I - <<'PY'
import pathlib, re, sys
tests = sorted(p for p in pathlib.Path('scripts/tests').iterdir() if p.suffix in ('.sh', '.bats'))
scripts = [p for d in ('scripts', 'scripts/ci', 'scripts/tests') for p in pathlib.Path(d).iterdir() if p.is_file() and p.suffix in ('.sh', '.py', '.bats')]
BEFORE = {'if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{', '(', 'time', 'exec', 'env', 'sudo', 'nohup', 'timeout',
          'bash', 'sh', 'source', '.', 'python3', 'in_dev'}

OR, END = ['||'], ['\n']

def commands(s):
    """The commands of a shell text, each a list of words: comments and here-documents are left out, quoted text stays in its word,
    and the commands inside $(...) and `...` come as commands of their own. OR stands for a ||, END for the end of a line."""
    out, cmd, word, i, docs = [], [], None, 0, []
    def end_word():
        nonlocal word
        if word is not None:
            cmd.append(word)
        word = None
    def end_cmd():
        nonlocal cmd
        end_word()
        if cmd:
            out.append(cmd)
        cmd = []
    def inner(i):  # s[i] is the ( of a $( : the text up to its )
        depth, k, q = 0, i, None
        while k < len(s):
            c = s[k]
            if c == '\\' and q != "'":
                k += 1
            elif q:
                if c == q:
                    q = None
                elif q == '"' and s.startswith('$(', k):
                    k = inner(k + 1)[1]
            elif c in '\'"':
                q = c
            elif c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
                if depth == 0:
                    return s[i + 1:k], k
            k += 1
        return s[i + 1:], k
    q = None
    while i < len(s):
        c = s[i]
        if c == '\\' and q != "'":
            if s[i + 1:i + 2] != '\n':
                word = (word or '') + s[i + 1:i + 2]
            i += 2
            continue
        if q != "'" and s.startswith('$(', i):
            text, i = inner(i + 1)
            out += commands(text)
            word = (word or '') + 'X'
        elif q != "'" and c == '`':
            k = s.find('`', i + 1)
            k = len(s) if k < 0 else k
            out += commands(s[i + 1:k])
            word, i = (word or '') + 'X', k
        elif q:
            if c == q:
                q = None
            else:
                word += c
        elif c in '\'"':
            q, word = c, word or ''
        elif c == '#' and word is None:
            while i < len(s) and s[i] != '\n':
                i += 1
            continue
        elif s.startswith('<<', i) and not s.startswith('<<<', i) and s[i - 1:i] != '<':
            m = re.compile(r'<<-?\s*([\'"]?)(\w+)\1').match(s, i)
            if m:
                docs.append(m.group(2))
                i = m.end()
                continue
            word = (word or '') + c
        elif c == '\n':
            end_cmd()
            for d in docs:
                m = re.compile(r'^\t*' + d + r'$', re.M).search(s, i + 1)
                i = m.end() if m else len(s)
            docs = []
            if out and out[-1] is not OR:  # a line that ends in || goes on
                out.append(END)
        elif c in ';&|()':
            end_cmd()
            if s.startswith('||', i):
                out.append(OR)
                i += 1
        elif c in ' \t':
            end_word()
        else:
            word = (word or '') + c
        i += 1
    end_cmd()
    return out

def runs(text):
    """The names of the scripts that a shell text runs."""
    return {n for cmd in commands(text) for n in runs_one(cmd)}

def runs_one(cmd):
    while cmd:
        w, cmd = cmd[0], cmd[1:]
        if re.fullmatch(r'-\w*c', w) and cmd:  # bash -c TEXT
            return runs(cmd[0])
        if w in BEFORE or re.match(r'-|\d+$|\w+=', w):
            continue
        return {w.rsplit('/', 1)[-1]}
    return set()

def dropped(text):
    """The scripts that a shell text runs on a line where || true, || : or || exit 0 throws a failure away."""
    got, line = set(), []
    for cmd in commands(text) + [END]:
        if cmd is not END:
            line.append(cmd)
            for w, x in zip(cmd, cmd[1:]):
                if re.fullmatch(r'-\w*c', w):  # bash -c TEXT
                    got |= dropped(x)
            continue
        if any(a is OR and b in (['true'], [':'], ['exit', '0']) for a, b in zip(line, line[1:])):
            got |= {p for c in line for p in named(runs_one(c))}
        line = []
    return got

def steps(text):
    """The run: texts of a workflow."""
    L, k = text.split('\n'), 0
    while k < len(L):
        m = re.match(r'^(\s*(?:- )?)run:\s*(.*)$', L[k])
        k += 1
        if not m:
            continue
        if not re.match(r'[|>][-+\d]*\s*(#.*)?$', m.group(2)):
            yield m.group(2)
            continue
        body = []
        while k < len(L) and (not L[k].strip() or len(L[k]) - len(L[k].lstrip()) > len(m.group(1))):
            body.append(L[k])
            k += 1
        yield (' ' if m.group(2)[0] == '>' else '\n').join(x.strip() if m.group(2)[0] == '>' else x for x in body)

def named(names):
    return {p for p in scripts if p.name in names}
def names(p):
    return named(runs(p.read_text(errors='replace'))) if p.suffix == '.sh' else set()
reached, todo = set(), {p for w in pathlib.Path('.github/workflows').glob('*.y*ml') for s in steps(w.read_text()) for p in named(runs(s))}
while todo:
    p = todo.pop()
    if p not in reached:
        reached.add(p)
        todo |= names(p) - reached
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
for w in sorted(pathlib.Path('.github/workflows').glob('*.y*ml')):
    text = w.read_text()
    for n, l in enumerate(text.split('\n'), 1):
        if re.search(r'continue-on-error["\']?\s*:', re.sub(r'(^|\s)#.*', '', l)):
            wrong.append(f'{w.name}:{n}: continue-on-error lets a failed check pass')
    for p in sorted({p for s in steps(text) for p in dropped(s)}):
        wrong.append(f'{w.name}: the failure of {p.name} is thrown away')
for r in sorted(reached):
    for p in sorted(dropped(r.read_text(errors='replace'))) if r.suffix == '.sh' else []:
        wrong.append(f'{r.name}: the failure of {p.name} is thrown away')
for w in wrong:
    print('FAIL', w)
print(f'{len(tests)} checks: {len([p for p in tests if p in reached])} run by a workflow, {len(rows)} by hand, {len(wrong)} wrong')
sys.exit(1 if wrong else 0)
PY
