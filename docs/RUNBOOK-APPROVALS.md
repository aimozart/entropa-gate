# Runbook: an approvals ledger that takes no more approvals

A node that stopped, or ran out of disk space, while it wrote an approval event can leave the event without its checkpoint, or a line cut
in the middle. The approvals ledger then refuses to be read, and `entropa-gate work approve` answers one of these for every new event:

- `verify failed: the last approvals checkpoint does not cover every record`
- `verify failed: the approvals ledger does not match its checkpoints or is malformed`

Nothing is allowed by such a ledger, and nothing that was acknowledged is lost. The work ledger and the decision ledger repair this
themselves; the approvals ledger does not, so a person has to. The second message can also mean that somebody changed the files: the
steps below then end at step 3 or 6, and the ledger is not to be repaired but investigated.

## Get it going again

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
