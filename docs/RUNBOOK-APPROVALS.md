# Runbook: an approvals ledger that takes no more approvals

A node that stopped, or ran out of disk space, while it wrote an approval event can leave the event without its checkpoint, or a line cut
in the middle. Nothing is allowed by such a ledger, and nothing that was acknowledged is lost.

## What the node puts right itself

Send the next valid event of this node with `entropa-gate work approve`, of whatever kind (one that is no approval event, or one for another
node, is refused before anything is put right). Before it judges that event against the ledger it puts these right, and says on standard error
what it did. When nobody reads that, the trace of what was set aside is the file named below, which stays and
which `scripts/node-monitor.sh` warns of. `entropa-gate work status` and `work verify` speak of the work ledger only: they say OK also while the
approvals ledger waits for its repair.

- A `deny` or a `consume` without its checkpoint gets the checkpoint: the request is refused, or its approval is used up, from then on.
- A `request` or an `approve` without its checkpoint is set aside in `records.log.uncovered-1` (or the next free number). Its sender was
  not told that it was recorded, and sends it again.
- A checkpoint line that was cut is moved to `checkpoints.log.partial-1` (or the next free number).

Until then every decision that asks the ledger is refused: reading it changes nothing. `work export` copies the files as they are. If the
event was itself refused (an old date, an unknown request), the repair was still done: the answer is about the event, not the ledger.

An event that is dated too far behind the node's clock is refused, so for one that must be sent again after a long stop its signer makes
a new one. A `deny` or a `consume` that waited is finished however old it is.

## What a person has to look at

The rest is left exactly as it is, and `entropa-gate work approve` answers one of these for every new event:

- `verify failed: the last approvals checkpoint does not cover every record`: more than one record without a checkpoint, or one that would
  not be recorded today. The reason stands in the message. `revoked` there means that the signer's key was revoked meanwhile, from that event on or
  earlier: if the event is a `deny`, let another approver deny the request in step 6 below.
  When the approvals directory was changed after the stop, there is a shorter way for a `deny` or a `consume`: put the directory of before back
  (`entropa-gate work directory`), send the next event, which finishes the one that waited, and then make the change again. Until one of the two
  is done the node takes no event.
- `verify failed: the approvals ledger does not match its checkpoints or is malformed`: usually a record line that was cut.

Either can also mean that somebody changed the files: the steps below then end at step 3 or 6, and the ledger is not to be repaired but
investigated.

### Get it going again

1. Stop everything that uses the node directory. Keep a copy: `cp -a NODE/approvals approvals-before`.
2. In `NODE/approvals`, take the number of events that the last whole checkpoint covers:

   ```sh
   C=$(wc -l < checkpoints.log)
   N=$(head -n "$C" checkpoints.log | tail -n 1 | grep -o '"size":[0-9]*' | cut -d: -f2)
   N=${N:-0}; echo "$N events are covered"; wc -l < records.log
   ```

3. `records.log` must have at least that many lines, and at most one more, whole or cut. If not, stop here: this is another fault.
4. Move what is not covered to files of its own, and keep the rest. The file names must not exist yet:

   ```sh
   set -o noclobber
   tail -n "+$((N + 1))" records.log > records.log.set-aside
   head -n "$N" records.log > records.keep
   head -n "$C" checkpoints.log > checkpoints.keep
   cat records.keep >| records.log
   cat checkpoints.keep >| checkpoints.log
   ```

5. Read what was set aside, before anything else is recorded: `LC_ALL=C awk '{ s = ""; for (i = 1; i < length($0); i += 2) { n = 16 * index(h, substr($0, i, 1)) + index(h, substr($0, i + 1, 1)) - 17; if (n > 31 && n != 127) s = s sprintf("%c", n) } print s }' h=0123456789abcdef records.log.set-aside`. `request_id`
   stands near the start and `type` at the end, behind the long signature.
6. **If it is a `deny` or a `consume`, have its signer send it again first** (`entropa-gate work approve`), and let nobody act on that
   request until it is recorded: until then the ledger does not know that the request was refused, or that its approval was used. Treat
   an event whose `type` was cut off in the same way. A `request` or an `approve` can simply be sent again. If the node still answers
   `verify failed`, put the copy of step 1 back and stop: this is another fault.
7. Keep `records.log.set-aside` and the copy.

An event is dated by its signer, and one that is too far behind the node's clock is refused, so the signer makes a new one.

## "This node's clock is behind its approvals ledger"

The node judged the time of every event before it recorded it, so an event that is dated ahead now means that the clock was set back since. Nothing is
open and only a denial is taken, as by such a clock an approval that ran out would be open again, and a recorded use would not count yet. Set the
clock right (the message names the time of the record); everything is then as before, and nothing in the ledger has changed. If the clock is right
and the message stays, the clock was ahead when that event was recorded, maybe long ago: one such event shuts the node until the time it names has
come. Then wait; a denial can still be recorded. Nothing is repaired by hand: do not change, cut or move the ledger, and do not set the clock ahead.

## Look before you sign

`entropa-gate work request --dir NODE` lists the requests that are still open, and `entropa-gate work request --dir NODE --id ID` shows one of them as the
ledger holds it: who asks (key id and role), for which node, the class, the hash of the subject, the label, how long and until when, and where it stands.
Compare the hash with the thing itself: the label is the requester's own word. Both write nothing, and show nothing of a ledger that does not verify.

## Going over to approval events of version 3

The first event of version 3 in a node's approvals ledger is the change, and it cannot be undone. Up to then you can go back to the older
program, after it you must not. A program built from 30 December 2026 on refuses the whole approvals ledger, also for reading, and says
`record N is not an approval event`. **One built before that day does not refuse:** it passes over the events of version 3, records events of
version 2 behind them, and goes on opening for approvals of version 2 that are not used yet. The current program counts nothing of what it
adds, but the older one acts on it. Do the steps in this order:

1. Update the program of whoever approves, and of everyone who checks a copy or a bundle of the ledger, the browser checker included. The
   new programs read all versions.
2. Back up the node directory (scripts/node-backup.sh), then update the node. From now on it refuses a request or an approval of version 2
   with `unsupported_version`; it still takes a denial and a use.
3. **Take every older program away from the node**: the one that was replaced, a second one that a timer or another user starts, and the one
   you kept to go back to. To see what a program does, let it work on a copy, never on the node: `cp -a NODE COPY`, let the new program record
   a first request of version 3 there, then give the program in question any other event for this node that is not in the ledger yet
   (`entropa-gate work approve --dir COPY < event.json`). `record N is not an approval event` means that it refuses such a ledger; `recorded index=`
   means that it passes over the event and must not be used after step 5; `refused:` with a short code says nothing: give it an event of version 2.
4. Update whoever makes requests (`Event::request_v3`; the answers are made with `Event::approve_request` and `Event::deny_request`).
5. Record a first request of version 3 at once, also when none is needed: it can be for anything and left to expire. Until then an open
   approval of version 2 stays usable, and its approver did not sign its lifetime or its label.

From that event on every open request of versions 1 and 2, of everybody, is shut (`older_version`): whoever still needs the action asks
again. Any one requester of the directory can cause this, once; that is not a fault.

A program of your own that calls `replay` of an older library, of whatever date, gets no refusal: it does not see the events of version 3, and it goes on
allowing open approvals of version 2 until they expire, which is seven days at most. Update it with step 1.
