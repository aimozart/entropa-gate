# Runbook: keys of a node

Covers a node made by `entropa-gate init`. Release signing keys are not covered here. The rotation and backup steps are run on
throwaway nodes by `scripts/tests/node-drills.sh`.

## Make
`entropa-gate init --dir DIR` on the machine that will use the key, as the user that will run it. It makes `DIR/platinum.key`
(mode 0600, directory 0700) and an empty ledger. Unix only. It refuses, and writes nothing, where files
of a node lie without their key, or where it cannot look: a new key could not verify what is there. Empty folders made beforehand
(a mount point) are no hindrance. Stopped half way, it leaves no key file, or a whole one: run it again.
A second name of the key that such a stop left (`.platinum.key.tmp-...`) is removed then; one that is another file is only named, since it may be
the only copy of a key. A backup takes neither along, and says so. Record the node's `key_id` (`entropa-gate status --dir DIR`) somewhere
the node cannot write: that is the value to pin with `--log-key`.

## Keep
- The key stays on the node. Nobody needs to read it.
- A backup holds the key: `GATE=... sh scripts/node-backup.sh backup DIR ARCHIVE`. Encrypt the archive before it leaves the
  machine, and keep the printed sha256 and a recent signed anchor apart from it.
- Restore: `sh scripts/node-backup.sh restore ARCHIVE NEW_DIR --sha256 HEX [--anchor FILE]`. Without a newer anchor from
  elsewhere, an older backup cannot be told from the newest one. The restored node
  is the subfolder `NEW_DIR/node`: that is the `--dir` to use. Never run two copies of a restored node.

## Rotate
A key cannot be changed in place: every record and checkpoint is checked under one key. To rotate:
1. Stop writing. Export a last signed anchor: `entropa-gate anchor export --dir OLD --out OLD.anchor --signed`.
2. Note the old `key_id`, the record count and the anchor's sha256, somewhere the node cannot write.
3. `entropa-gate init --dir NEW`, record the new `key_id`, and point writers at NEW.
4. Give the new `key_id` to whoever pins the old one. After the first record in NEW take its first anchor
   (`entropa-gate anchor export --dir NEW --out NEW.anchor --signed`) and give the node monitor NEW and that file: with the old anchor it
   raises `alarm integrity ... an anchor file is for another log`.
5. Keep OLD, with its key file, read-only and backed up: this program needs the private key file to verify the old ledger.
   Without it, first compare the `key_id` of the `proposer_pubkey` in checkpoints.log with the one you noted (the key in that file is
   the ledger's own word), then `tools/ledger_reader/read_ledger.py` reads the ledger with that public key alone.
   `entropa-gate check --dir OLD --anchor OLD.anchor`.

Rotate when a person with access leaves, when the machine or a backup may have been read, and on the interval you choose.

## If a key may be exposed
There is no revocation of a node's log key. Whoever holds it can sign a different history. What limits that: anchors and
witness statements kept elsewhere before the exposure.
1. Stop writing and take the node off the network. Copy the directory; do not repair it.
2. Check it against the last anchor you trust from before the exposure: `check --dir DIR --anchor FILE --require-anchor`.
   `fork_detected`, `rolled_back` or `rewritten_since_anchor` says that the history was changed. `ok_anchored N` speaks only for the
   first N records: whoever has the key can add records after them that check as well, so treat every later one as unproven.
3. Rotate. Tell those who pin the old `key_id` to stop accepting anything it signed after that anchor.

Keys of approvers are different: the directory entry takes a `revoked_at`. It is a position in the approvals log, not a time: events
from that index on are refused. `0` refuses everything the key ever signed. A time written there is a very large index, so the
key would stay active.

To revoke one, write the whole directory again (it replaces the one before; a key left out is unknown, not revoked) and set it:
```
{"actors":[{"key_id":"51656800a00eaa9e","pubkey":"HEX OF THE PUBLIC KEY","role":"human","may_approve":["merge"],"may_attest_for":[],"revoked_at":4}]}
```
`entropa-gate work directory --dir DIR --file FILE`. To refuse everything from now on, `revoked_at` is the number of events in the log:
`wc -l < DIR/approvals/records.log` (0 if there is no such file); take a
lower one if the key may have been misused before. If a stop left the last event without its checkpoint (`wc -l` counts one more in
`records.log` than the last line of `checkpoints.log` names as `size`), take that `size`: the waiting event may be set aside, and with
the higher number the revoked key could still record one event in its place. It answers `stored`; a line `warning: ... STILL ACTIVE` or `ACTIVE AGAIN`
means that the key is not revoked. An event signed with a revoked key is then answered `refused: revoked`.

**An approval that is not used yet ends with the key of its approver**, whatever number stands in `revoked_at`, also one the log has not reached:
the gate answers `ApproverRevoked` and the node refuses its use (`approver_revoked`). The same holds for an approval on the word of a person
without a key, when that person's entry is revoked. What was used or denied before stays so. Whoever still needs the action asks again, and somebody
else approves. **Never take a revocation out again:** an unused approval of that key is then open again until it runs out, and a denial cannot be
put on top of it, as the request is decided already. The node warns when a new directory does that (`ACTIVE AGAIN`).

A number lower than the events the key has signed makes those events stop counting. Per request that such an event belongs to:
- approved and not used yet: it is shut;
- used: it stays shut, also when another approver approves it. The record of the use stays in the ledger;
- denied: it stays shut.

An approval or a use of such a request is refused with `unsettled`; a denial is taken. Whoever still needs the action asks again (a new
request). A number above all of them leaves every answer as it was but for the approvals that are not used, and so does the old directory put back, unless a denial was recorded in
between: an approval that was not used yet then stays shut. Taking a key out of the directory does the
same to everything it ever signed, so revoke a key and never take it out.

## Tokens of the work ledger
`entropa-gate work revocations --dir DIR --file LIST` puts a signed list of revoked tokens in force. No program here issues tokens or
signs such a list: whoever runs the issuer does that with the `entropa-tokens` library (`issue_a`, `issue_revocations`).
**Every new list must name every token revoked before.** It replaces the list in force: one that leaves a token out makes it valid again.
