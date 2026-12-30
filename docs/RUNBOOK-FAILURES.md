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
  machine, and give them as `--work-seen RECORDS:ROOT`. Note them only when two runs, one after the other, give the same pair: while
  an event is being recorded the two can belong to different sizes, and comparing with such a pair raises a false alarm.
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
| `checkpoint_mismatch` | records and checkpoints do not fit | after a crash one record without its checkpoint is usual: the next `record` saves it aside (**drill**). Anything else: as below |
| `signature_invalid`, `key_changed_unlogged` | something was not signed by this node's key | as below |
| `fork_detected`, `rewritten_since_anchor`, `rolled_back` | the ledger is not the one the anchor was taken from | as below; if you restored an old backup, that is the reason |
| `anchor_missing` | an anchor was asked for and none was given | give the newest one |
| `clock_regression` | the clock went back between two checkpoints | set the clock right; the records are intact |

**As below:** treat it as a change by somebody. Find the newest backup that checks against your newest anchor and restore it into a NEW
directory (`docs/RUNBOOK-KEYS.md`) (**drill**). Records made after that backup are only in the copy. If the key may have been read, rotate it too.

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

## `warn witness`, `alarm witness`
Look whether the witness answers, then the network. On a node that asks its witness from time to time some records are always behind: set
`--max-unwitnessed` a little above what you see on a good day. The node goes on deciding; what no witness has signed is what a rollback could hide.
A program that reports two different statements for one size (an equivocation), or a changed witness key: keep both statements, ask the
operator of the witness, and count on neither until it is explained.

- `alarm witness` with `the ledger went back`: a witness signed more records than the ledger holds. The ledger was cut, or an older copy was put in
  its place, by hand or from a backup; an anchor older than the cut does not show it. Do **For every alarm**, and look for the longer ledger.
- `alarm witness` with `another root`: the witness signed other records than these at the same length. Whoever holds the key wrote the ledger
  again, or the witness file belongs to another node. As for `went back`; ask the operator of the witness for the statement they keep.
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
