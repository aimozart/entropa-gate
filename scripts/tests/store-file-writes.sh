#!/usr/bin/env bash
# Every place the store crates (ledger, tiers, platinum, gate, nodecore) create or replace a file or a directory, outside test code,
# is listed below by file, enclosing function and kind of call, with the exact count and why: it is made durable (written under
# another name and synced, its directory synced; see crates/ledger/src/durable.rs), it holds no ledger state, or it is marked
# pending (not yet made durable; stated in docs/public/KNOWN-LIMITS.md). A
# new call, one more in a listed function, or a listed one taken out fails, so each change says again which it is. Only tracked
# files are scanned; comments, strings and test code are not.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
LIST=$(cat <<'LIST'
# durable: the helpers themselves
crates/ledger/src/durable.rs create_dir_durably create_dir 1       # parent synced; removed again if that fails
crates/ledger/src/durable.rs create_new_durably create_new 1       # temporary file, synced before it is linked
crates/ledger/src/durable.rs create_new_durably hard_link 1        # linked into place, then the directory synced
crates/ledger/src/durable.rs finish_append set_len 1               # cuts a new file back to empty when its directory sync fails
crates/ledger/src/durable.rs open_append create 1                  # append; finish_append syncs the data and a new name
crates/ledger/src/durable.rs replace_durably create_new 1          # temporary file, synced before the rename
crates/ledger/src/durable.rs replace_durably rename 1              # renamed over the old file, then the directory synced
# durable: synced by hand
crates/ledger/src/store.rs repair_cut_tails create_new 1           # side file synced, directory synced, before the cut
crates/ledger/src/store.rs repair_cut_tails set_len 1              # the cut, after the side file is durable
crates/ledger/src/store.rs set_lines_aside create_new 1         # side file synced, directory synced, before the cut
crates/ledger/src/store.rs set_lines_aside set_len 1            # the cut, after the side file is durable
crates/gate/src/work.rs replace_file create_new 1                  # temporary file, synced before the rename
crates/gate/src/work.rs replace_file hard_link 1                   # keeps the previous file to put back if the sync fails
crates/gate/src/work.rs replace_file rename 2                      # into place (directory synced), and the put-back
crates/gate/src/work.rs queue create_new 1                         # temporary entry, synced before it is linked
crates/gate/src/work.rs queue hard_link 1                          # linked into place, then the directory synced
# pending: not yet made durable (the node key file and its directories, the exported anchor, the outbox directories and moves)
crates/gate/src/keys.rs private_dir dir_builder 1                  # pending: a new data directory's parent is not synced
crates/gate/src/keys.rs init create_dir 1                          # pending: the ledger directory's parent is not synced
crates/gate/src/check.rs write_new create_new 1                    # pending: the anchor file is synced, its name is not
crates/gate/src/check.rs write_new_whole hard_link 1              # pending: the anchor's name is linked to the synced file, not synced
crates/gate/src/work.rs queue dir_builder 1                        # pending: outbox/ and done/ parents are not synced
crates/gate/src/work.rs replay_outbox dir_builder 1                # pending: stuck/'s parent is not synced
crates/gate/src/work.rs rename_to_free rename_with 1           # pending: the one step out of the queue, not synced either
crates/gate/src/work.rs move_into hard_link 1                      # pending: moves to stuck/ and done/ are not synced
crates/gate/src/work.rs move_into rename 1                         # pending: the same, for a directory
# no ledger state
crates/ledger/src/store.rs locked create_new 1                     # lock file: no data, made again when missing
crates/ledger/src/switch.rs take_folder_lock create_dir 1          # lock folder: no data, made again when missing
crates/ledger/src/switch.rs lock_becomes_folder create_dir 1       # the same folder, before it takes the lock file's place
crates/ledger/src/switch.rs lock_becomes_folder rename 1           # into that place; the ledger directory is synced after
crates/ledger/src/switch.rs exchange rename_with 1                 # into that place in one step; synced after by its caller
crates/tiers/src/append.rs lock create_new 2                       # lock files: no data, made again when missing
crates/gate/src/work.rs held_lock create_new 1                     # lock files (revocations, rate count): no data, made again when missing
crates/gate/src/rate.rs write create 1                             # the count of calls, under a second name, synced before the rename
crates/gate/src/rate.rs write truncate 1                           # the same: what a stop left there is written over
crates/gate/src/rate.rs write rename 1                             # into place (directory synced)
crates/platinum/src/lib.rs new_private_dir dir_builder 1           # a snapshot's private copy for reading: scratch
crates/platinum/src/lib.rs copy_private create_new 1               # a snapshot's private copy for reading: scratch
crates/gate/src/plant.rs plant fs_write 1                          # test helper behind feature `plant`
crates/gate/src/plant.rs plant rename 1                            # test helper behind feature `plant`
crates/gate/src/work.rs export_work create_dir 2                   # export to a folder the operator names: made again by rerunning
crates/gate/src/explorer.rs generate create_dir 1                  # explorer pages to a folder the operator names: regenerated
LIST
)
want=$(printf '%s\n' "$LIST" | sed -e 's/#.*//' -e 's/[[:space:]]*$//' | awk 'NF==4{print $1" "$2" "$3" "$4}' | sort)
have=$(git ls-files -- crates/ledger/src crates/tiers/src crates/platinum/src crates/gate/src crates/nodecore/src | grep '\.rs$' | python3 -I -c '
import re, sys
KINDS = [
    ("create", r"\.create\(\s*true\s*\)"), ("create_new", r"\.create_new\(\s*true\s*\)"), ("truncate", r"\.truncate\(\s*true\s*\)"),
    ("fs_write", r"\bfs::write\s*\("), ("fs_copy", r"\bfs::copy\s*\("), ("rename", r"\bfs::rename\s*\("),
    ("rename_with", r"\brename(at_with|_with|at2?|atx_np)\s*\("),
    ("hard_link", r"\bhard_link\s*\("), ("file_create", r"\bFile::create\s*\("), ("dir_builder", r"\bDirBuilder::new\s*\("),
    ("create_dir", r"\bcreate_dir(_all)?\s*\("), ("set_len", r"\.set_len\s*\("),
]
LIT = re.compile(r"//[^\n]*|/\*.*?\*/|r(#*)\"(?:.|\n)*?\"\1|b?\"(?:\\.|[^\"\\])*\"|b?\x27(?:\\.|[^\\\x27])\x27", re.S)
TEST = re.compile(r"#\[\s*(test\b|cfg\s*\((?![^\]]*not\s*\(\s*test)[^\]]*\btest\b)")
TOK = re.compile(r"#\[[^\]]*\]|\bfn\s+\w+|[{};]|" + "|".join("(?P<%s>%s)" % k for k in KINDS))
counts = {}
for f in sys.stdin.read().split():
    s = LIT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), open(f, encoding="utf-8").read())
    depth, stack, pending, test_next, test_depth = 0, [], None, False, None
    for t in TOK.finditer(s):
        x = t.group(0)
        if t.lastgroup:
            if test_depth is None and not test_next:
                k = (f, stack[-1][0] if stack else "-", t.lastgroup)
                counts[k] = counts.get(k, 0) + 1
        elif x.startswith("#["):
            test_next = test_next or (test_depth is None and bool(TEST.match(x)))
        elif x.startswith("fn"):
            pending = x.split()[1]
        elif x == ";":
            pending, test_next = None, False
        elif x == "{":
            depth += 1
            if test_next and test_depth is None:
                test_depth = depth
            test_next = False
            if pending:
                stack.append((pending, depth))
                pending = None
        else:
            if test_depth == depth:
                test_depth = None
            if stack and stack[-1][1] == depth:
                stack.pop()
            depth -= 1
for (f, fn, k), c in sorted(counts.items()):
    print(f, fn, k, c)
' | sort)
if [ "$want" != "$have" ]; then
  echo "FAIL file creates and replaces in the store crates differ from the list in $0 (< listed, > found):"
  diff <(printf '%s\n' "$want") <(printf '%s\n' "$have") | grep '^[<>]' || true
  echo "     make the new one durable (crates/ledger/src/durable.rs) or say why it holds no ledger state, then update the list"
  exit 1
fi
echo "ok   every file create and replace in the store crates is listed ($(printf '%s\n' "$have" | wc -l) entries)"
