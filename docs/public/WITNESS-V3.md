# Moving a witnessed log to v3 checkpoints

A witness accepts v3 checkpoints only for the ledger ids listed for the log's key. A key with a list takes nothing else:
its v1 and v2 checkpoints are refused from then on. No tool of this version writes v3 checkpoints yet.

## Rule
List a ledger id only after the witness has cosigned that ledger's v1 or v2 history up to the size you move at: once the
key has a list the older versions are refused, and the witness cannot catch up on them. The list is a change to the
witness's configuration, made by the witness's owner.

Do not remove a list once the witness has cosigned v3 for the key. The witness remembers it in its state and refuses v1 and v2 for that key even without the list; a state directory or bucket that is lost or replaced does not remember, so if you must remove a list, set `allow_first` to `false` first.

## Step
1. Read the ledger id: `log_id` in the ledger's `ledger.id` file (64 hex digits).
2. Before the changeover, note the last statement the witness signed for this key (size and root).
3. Add the list to the key's entry in `WITNESS_LOGS` (or the file named by `WITNESS_LOGS_FILE`), one id per ledger that
   signs with this key, and restart the witness:

```json
[
  {
    "pubkey_hex": "<the log's public key, hex>",
    "allow_first": true,
    "v3_ledgers": [
      "1111111111111111111111111111111111111111111111111111111111111111",
      "2222222222222222222222222222222222222222222222222222222222222222"
    ]
  }
]
```

4. `allow_first` lets the witness accept each listed ledger's first v3 checkpoint. It does not check that this checkpoint
   continues the older history: compare the noted size and root with the ledger yourself.

The witness does not start with an empty list, an id that is not 64 lowercase hex digits, or an id listed twice.
