# Runbook: when a node looks wrong

`scripts/node-monitor.sh` looks at one node directory and prints one line for each thing it looked at. This page says what to do for each
line. The steps marked **drill** are run on throwaway nodes by `scripts/tests/failure-drills.sh`.

It is for nodes of `entropa-gate`, and of `entropa-platinum` with the one shared key (`platinum.key`). A node of `entropa-platinum` with a key for each
ledger (`decisions.key` and others) it cannot check yet: the line is `alarm integrity` and names such a node. Use `entropa-platinum verify` there.

## Set it up
```
GATE=/path/to/entropa-gate sh scripts/node-monitor.sh NODE_DIR --anchor ANCHOR --max-behind 1000 --max-quiet 86400
```
- Run it from your own scheduler (cron, a systemd timer), as the user of the node: the check reads the node's key file. Exit code: 0 all ok,
  1 a warning, 2 an alarm, 3 a wrong call. It sends nothing; let the scheduler tell you when the code is not 0, and when it did not run at all.
- It reads the whole ledger each time. Set the interval well above the seconds it prints.
- `ANCHOR` is the file of `entropa-gate anchor export --dir NODE_DIR --out ANCHOR --signed`. Export one regularly, under a new name each
  time, and keep it on another machine; give the monitor the newest. Without one, a ledger that the key holder rewrote looks sound.
- An anchor covers the decision ledger only. For a work ledger, note `records=` and `root=` of the monitor's `work` line on the other
  machine, and give them as `--work-seen RECORDS:ROOT`. A pair noted with
  an older build while an event was being recorded can belong to two sizes, and raises a false alarm: note a new one.
- It verifies the decision ledger and the work ledger. `evidence-ledger`, `council-ledger` and `approvals` it does **not** verify: it only names files
  set aside in them, and holds the first two against what a witness signed. Verify those with the program that writes them.
- The limits (`--disk-warn 70`, `--disk-alarm 85`, `--max-behind`, `--max-quiet`, `--max-unwitnessed 0`) are starting points: set them from your own node.
- It does not see: whether a server answers (`GET /healthz` says only that it runs), what a program wrote to its error output, or a rise in
  refusals. Watch those apart.

## For every alarm
1. **Stop the writers.** Do not repair, delete or restart anything in the node directory: it is the evidence.
2. Copy the whole directory (`cp -pR NODE_DIR COPY`) and work on the copy. The copy holds the private key: keep it as you keep the key.
3. Look at the copy again: `entropa-gate check --dir COPY --anchor ANCHOR --require-anchor`. (**drill**)

## `alarm node`
The directory is not there, or this user cannot read it: a moved disk, a wrong path, a changed owner. Nothing was looked at.

## `alarm integrity`
The word after `exit 1:` is the finding.

| word | what it means | then |
|---|---|---|
| `format_error` | a line is cut or is not a ledger line | after a crash or a full disk: the next `record` saves a cut last line aside and goes on (**drill**). Anywhere else: as below |
| `checkpoint_mismatch` | records and checkpoints do not fit | after a crash one record without its checkpoint is usual, and `check` then says so on stderr (`the last record has no checkpoint yet`) after waiting 5 seconds for a writer: the next `record` saves it aside (**drill**). With more than one every append is refused: see **More than one record without a checkpoint**. Anything else: as below |
| `signature_invalid`, `key_changed_unlogged` | something was not signed by this node's key | as below; if it is the last checkpoint, every append is refused too: see **A last checkpoint this node did not sign** |
| `fork_detected`, `rewritten_since_anchor`, `rolled_back` | the ledger is not the one the anchor was taken from | as below; if you restored an old backup, that is the reason |
| `anchor_missing` | an anchor was asked for and none was given | give the newest one |
| `clock_regression` | the clock went back between two checkpoints | set the clock right; the records are intact |

**As below:** treat it as a change by somebody. Find the newest backup that checks against your newest anchor and restore it into a NEW
directory (`docs/RUNBOOK-KEYS.md`) (**drill**). Records made after that backup are only in the copy. If the key may have been read, rotate it too.

### More than one record without a checkpoint
The program writes a checkpoint after each record, so a stop leaves one record without a checkpoint at most. When there are more, every append
is refused and the ledger stays as it is (**drill**). The message gives two numbers: the records there are, and how many the last checkpoint
covers. A last line that is cut short counts as a record. First stop the writers and copy the directory, as for every alarm. Then
find out which of the three it is:

1. **The checkpoints were lost.** So it is when an anchor, a backup, a root you noted, or an answer a caller got names a `size` above the
   covered number: records that were acknowledged have no checkpoint now. Restore the newest backup that checks against your newest anchor,
   as in **As below** (**drill**). Never go on with this ledger.
2. **An older program wrote here and its appends failed.** Programs built before 17 December 2026 (the early node build 0.2.0 is one) left a record
   behind each time the checkpoint could not be written: a full disk, a wrong owner. So it is when the last writer was such a program, its callers
   were told of errors, there is one record for each of those errors, and nothing names a `size` above the covered number. Put right what
   stopped it. Look at each record (the command below): the old program signs whatever stands there, without reading it. Is every one a call you
   know? Then let the **old** program write one more record, whose checkpoint covers them all, verify with the new program, and only then
   change to the new one. The failed calls are in the ledger from then on; do not send them again. (Tried by hand with the build of 0.2.0: three
   failed appends, then one more; both programs verify the result. No drill: the old program is not in this repository.)
3. **You cannot tell.** Keep the whole directory as it is; it is the evidence. Note the covered number and the `root` of the last line of
   `checkpoints.log`, if there is one, on another machine. Start a new node in a new directory (`entropa-gate init --dir NEW_DIR`) and record there
   (**drill**). The new node has its own key: what checks the old one by its key must be told of the new.

The records after the covered number (`C`), one after the other, each a JSON event with its time `ts` and its hashes:
```
tail -n +$((C + 1)) COPY/ledger/records.log | LC_ALL=C awk '{ s = ""; for (i = 1; i < length($0); i += 2) { n = 16 * index(h, substr($0, i, 1)) + index(h, substr($0, i + 1, 1)) - 17; if (n > 31 && n != 127) s = s sprintf("%c", n) } print s }' h=0123456789abcdef -
```

### Fewer checkpoints than records in an OK line
The program writes a checkpoint after each record, so in `OK records=N checkpoints=N` both numbers are the same. Fewer checkpoints mean that one of
them covers several records. A program built before 17 December 2026 could leave that after writes that failed; a ledger that somebody changed can
look like that too. `verify` cannot tell the two apart. Compare the ledger with an anchor, or with a size and root you noted before. If it does not
fit them, or there is none and nobody knows of failed writes, take it as an alarm: **For every alarm**.

### A last checkpoint this node did not sign
Before the program adds a record it looks whether the last checkpoint was signed with this node's key. If not, every append is refused and the
ledger stays as it is (**drill**): the next checkpoint would put this node's signature under records that somebody else may have changed. The
approvals ledger says `an approvals checkpoint does not verify` instead. First stop the writers and copy the directory, as for every alarm. The message says which of the two it is, as far as the file shows it:

1. **It names another key.** Usually the node has another key than when the ledger was begun: `keys-add` on a node that had one key for all its
   ledgers, another cloud key or key version in the settings, a key file from another backup. Is the old key still there? Put it back, and the
   ledger goes on (**drill**). Is the new key meant to stay? Then begin a new ledger under it in a new directory (**drill**) and keep the old one,
   which stays readable and verifies under its own key (`docs/KEYS1-MIGRATION.md`). If nobody changed a key, it is the second case.
2. **It names this key, but its signature does not fit.** The file was changed, by somebody or by a bad disk. Do as in **As below**: the newest
   backup that checks against your newest anchor, into a new directory (**drill**). Do not take the line out by hand and go on: without the line
   nobody can tell which records it covered.

### Another ledger's files in the folder
A node may sign several ledgers with one key, so a ledger in the wrong folder has right signatures. Before the program adds a record it
looks whether the last record is one that ledger may hold. If not, the append is refused and the ledger stays as it is; a verify
of that ledger fails too. The message names the kind of the last record. Usually a restore put a ledger into the folder of another one: stop
the writers, copy the directory, and put each ledger back into its own folder. If nobody restored anything, do as in **As below**.
Only the last record is looked at here. The approvals ledger has a check of its own: every record there must be an approval event, or the ledger
is not used at all (`record N is not an approval event`): nothing is recorded, and no approval in it counts, until this is put right.
A program built from 30 December 2026 on that does not know approval events of version 3 yet says the same of a ledger that holds one: there nothing is wrong with the files, and the
program is to be updated (docs/RUNBOOK-APPROVALS.md). Newer programs say so themselves (`a newer version than this program knows`).

### A ledger with version 2 records
`this ledger holds version 2 records, or was being changed to them`: this call reads such a ledger but writes version 1 records
only, and one of those after a version 2 record would make every later verify fail. Nothing was written, and nothing is damaged. The ledger
says it in its last record, in `ledger.id` (`{"format":4,"records":2}`), or by a folder where the lock file `.lock` was. Record with
`entropa-gate record`, or `entropa-platinum log` and `serve` of a program that knows the command `names`.
Do not remove `ledger.id` or `.lock` to get past this: the last record still says it. A program built before 28 December 2026 says only
`the ledger does not open`.

`the header of this ledger says version 2, but it holds no version 2 record`: either `names` was stopped half way, or records were cut off the end of the
ledger. First compare the number of records with your newest anchor, or with a witness. If none is missing, give the same `names` command again; it
finishes the change. If records are missing, do as in **As below**.

`PLATINUM_LEASE_BUCKET is set`, from `entropa-platinum names` or `word`: this node shares its storage with other machines, and its names cannot be
written in this release. Nothing was changed.

`this node is not set up for work records`, from `entropa-gate names --ledger work`: run `entropa-gate work configure` first. It writes the
public key that `work verify` reads. If it answers `already configured`, one of its two files is missing: give it `--replace`.

`N event(s) wait in the outbox`, from `entropa-gate names --ledger work`: they were made for version 1 records and go in first. Run
`entropa-gate work replay --dir NODE_DIR`. If it refuses the same event every time, nothing else can record it either, and it keeps every later
event and the change waiting. The replay says why; put that right if it can be. If not, move the file with the lowest number out of
`NODE_DIR/outbox` into `NODE_DIR/outbox/stuck` (`mkdir -m 700` it if it is not there), and replay again. Nothing is lost, but that event is
not in the ledger: `work status` goes on naming it, and what it says has to be recorded again. After the change, `names` and `word` no longer
wait for the outbox, and an event that waited gets the names in force when it is recorded.

`the ledger header is not valid`: the small file `ledger.id` in the ledger's folder is wrong, and because of it nothing opens; it says nothing about
the records. Find out who wrote it. A ledger with version 2 records has the one text of the next paragraph there. One with version 3 checkpoints
has its log id there: take the file from the newest backup. A ledger with neither needs no such file: move it aside, and verify.

`its header (ledger.id) ... is gone or says something else`: somebody took the header away, or a copy left it out. Look for the reason first. The header of every
such ledger is the same one text, `{"format":4,"records":2}`, without a line end; put that file back and record again. Reading needs no header.
Put it back before anything records: in a copy without both `ledger.id` and `.lock`, every program that writes version 1 records only, a newer one too, adds one, and verify fails from then on.

`something that is not this program's stands at .lock.swap`: the change to version 2 puts a new lock folder there for a moment, and nothing else does. An empty folder or an empty file of
that name is left by a stopped change, and the program clears it. Anything else somebody put there: look at it, move it out of the ledger's
folder, and give the command again.

`the lock of this ledger ... is a link`: the program makes `.lock` itself and never as a link. Find out who put it there, move the link away, and
give the command again; the program makes its lock anew.

Copy such a ledger folder whole (`cp -a`, or `scripts/node-backup.sh`): `cp ledger/*` leaves out `.lock`, which keeps programs built before
28 December 2026 out. If one of them has written to such a copy, verify says `a version 1 record after a version 2 record`. Do not take lines out by
hand. Stop that program and keep the copy, because it alone holds what was recorded since. Go on with the original, or with the newest backup that
checks against your newest anchor (as in **As below**), and record there again, with the present program, what the copy holds more.

`the check did not end within the time limit`: raise `--time-limit` if the ledger has grown, otherwise look at the disk.
`exit 126` or `exit 127`: the program itself was not found or cannot run. The ledger was not looked at.

## `warn integrity`
The ledger fits together, but no anchor was given, so a ledger that the key holder rewrote would look the same. Give the monitor one.
A node that records only work has no decisions to anchor: say so with `--no-decisions`, and 0 of them is ok. If the line then says that there are
decisions, something records into this node that should not. Never give the option to quiet a node that should decide: an emptied ledger would be ok.

## `warn anchor`
Export a new anchor and move it to the other machine. Until then a rollback could hide the newest records.

## `warn set-aside`
A writer died or the disk was full in the middle of a write. What it had not finished is in a file `*.partial-N` or `*.uncovered-N`; it was never
acknowledged, and the ledger is sound without it. Find out why the writer died. The warning stays while the files are there; keep them
with your notes of the event and move them out of the directory when it is closed.

## `alarm work`, `alarm queue`, `warn queue`
- `warn queue`: events wait. `entropa-gate work replay --dir NODE_DIR` records them. If they wait again, another program holds the ledger.
- `alarm queue` with `stuck`: these events will not be recorded by trying again. `work status` names each with its reason.
- `alarm queue` with `cannot be read`: run `entropa-gate work status --dir NODE_DIR`; it names what is wrong with `NODE_DIR/outbox` (another owner or mode,
  a file or a link in its place, a folder in it, or a file not named by its number (`00000001.json`), that no replay looks into). Events may wait there: move nothing out before you have a copy.
  Until it opens again `work replay` ends with an error and `work record` refuses, so that no event goes ahead of an older one. Such a folder or file stops
  neither recording nor the events beside it; both commands name it.
- `alarm queue` with `no number is left` in the answer of `work record`: an entry in the outbox or its `done` folder has the highest number there can be.
  The node never makes one; look who put it there.
- `warn queue` with `unfinished`: a command was stopped while it wrote an entry (`.writing-*`, older than an hour). Its caller got no answer, unless
  the entry is there under its number too. Compare it with your notes, record the event again if it is missing, then move the file out.
- `alarm work`: as for `alarm integrity`, with `entropa-gate work verify`. `does not extend the one verified before` and `shorter than the one
  verified before` mean that it is not the ledger whose root you noted.
- `work record` says `refused: rate_cap`: the token made as many calls in the last 60 seconds as it may. The event is not kept; give it again after a
  minute. When it comes back again and again, look at what the holder of the token does, or have a token with a higher `rate_cap` issued.
- `work record` says that `work-rate.json` cannot be written: the count of the token's calls is kept in the node's own folder, so that folder must be writable
  for its owner. Make it so and give the event again; nothing was recorded.
- `work record` says that another process has held `.work-rate.lock` for 5 s: many calls came at once, or one that holds it is stopped. Nothing was recorded;
  give the event again. When it stays so, look for a stopped `entropa-gate` process.
- `work record` says `work-rate.json cannot be read`: the count of each token's calls is damaged, a link, or can be written by others. Nothing is recorded
  until it is right. Find out who changed it, then move it away: the count starts at zero, and the node makes a new one.

## `warn witness`, `alarm witness`
Look whether the witness answers, then the network. On a node that asks its witness from time to time some records are always behind: set
`--max-unwitnessed` a little above what you see on a good day. The node goes on deciding; what no witness has signed is what a rollback could hide.
A program that reports two different statements for one size (an equivocation), or a changed witness key: keep both statements, ask the
operator of the witness, and count on neither until it is explained.

- `alarm witness` with `the ledger went back`: a witness signed more records than the ledger holds. An export of the node program says it on
  stderr too (`N witness statement(s) are about more records than the M of this ledger`), without checking who signed them, and goes on. The ledger was cut, or an older copy was put in
  its place, by hand or from a backup; an anchor older than the cut does not show it. Do **For every alarm**, and look for the longer ledger.
- `alarm witness` with `another root`: the witness signed other records than these at the same length. Whoever holds the key wrote the ledger
  again, or the witness file belongs to another node. As for `went back`; ask the operator of the witness for the statement they keep.
  A sync and an export say the same (`signed another root for N records than this ledger has`). Keep `witness-state.json` and
  `witness-statements.jsonl` as they are: they are the evidence, and taking them away only hides the difference.
  When an export says that the line is signed with `not the key of a witness this node kept`, somebody may have added it: find out who
  can write to the ledger folder, and compare the line with the witnesses you know before you believe it or set it aside.
  When an export says `N line(s) in witness-statements.jsonl name this ledger with another root than it has and were not checked`, 200 false lines
  stand before them, and somebody put them there. Copy the whole file to another place first: it is evidence. Find out who can write to the folder.
  Then take the first 200 lines that hold this ledger's `log_id` with another root than the ledger has at that `size` out of the file in the ledger
  folder (the program has checked those: none is rightly signed), and export again: it checks the next 200, and names a true statement when there is one.
- `warn witness` with `no checkpoint over N records`: a checkpoint that a witness signed is not in the ledger any more. Checkpoints are never
  taken out by the program. As for `went back`.
- `warn witness` with `without a root`: an early version of the program kept no root, and the next larger ledger that witness signs writes one. If the line stays, or
  a root was there before, somebody took it out: then as for `another root`.
- The file `witness-state.json` lies on the node itself. Whoever can write there can change it too: an anchor and the statements that the witness
  keeps are the evidence, this line is the early sign.

## `warn disk`, `alarm disk`
Make room, but never by cutting or deleting a ledger file. If there is no room to make, stop, export an anchor, and go on with a new node (as in a
key rotation). A full disk stops recording; it does not damage what is recorded.

## `warn quiet`, `alarm quiet`
Nothing was recorded for longer than you expect, in the ledger named (`ledger` for decisions, `work` for work events). Look at the program that should be recording: a gate that is bypassed is quiet too.
With `in the future`: the clock was set back, or the file's time was changed by hand. Set the clock right first; the line goes when the next record is written.
`alarm quiet`: there is no record file at all, so nothing was ever recorded here, or this is not the directory you mean.
