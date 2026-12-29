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
4. Give the new `key_id` to whoever pins the old one.
5. Keep OLD, with its key file, read-only and backed up: this program needs the private key file to verify the old ledger.
   `entropa-gate check --dir OLD --anchor OLD.anchor`.

Rotate when a person with access leaves, when the machine or a backup may have been read, and on the interval you choose.

## If a key may be exposed
There is no revocation of a node's log key. Whoever holds it can sign a different history. What limits that: anchors and
witness statements kept elsewhere before the exposure.
1. Stop writing and take the node off the network. Copy the directory; do not repair it.
2. Check it against the last anchor you trust from before the exposure: `check --dir DIR --anchor FILE --require-anchor`.
3. Rotate. Tell those who pin the old `key_id` to stop accepting anything it signed after that anchor.

Keys of approvers are different: the directory entry takes a `revoked_at`. It is a position in the approvals log, not a time: events
from that index on are refused. `0` refuses everything the key ever signed. A time written there is a very large index, so the
key would stay active.
