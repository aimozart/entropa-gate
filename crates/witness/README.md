# entropa-witness

The core of a checkpoint witness for an append-only log. A witness checks a log's signed checkpoint, checks that it extends
the last checkpoint it accepted for that log, stores the new one with compare-and-swap, and only then signs a statement. There
is no network or storage code here: the caller supplies the state store, the signer and the time.

## Example

```rust
// a log is configured by the hash of its public key, and anything but a well-formed request is refused
let id = entropa_witness::log_id_for("00ff");
assert_eq!(id.len(), 64);
assert!(entropa_witness::decode_request("{}").is_err());
```

## Limits

- A witness statement says only that this witness saw this checkpoint and that it extended the one it saw before. It does not
  show what the log left out, or a second history the witness was never shown.
- The guarantee is only as good as the state store: a store that loses or rolls back its state loses the memory against
  rollback, and two instances need one shared store with a real compare-and-swap.
- A reader must check a statement against a witness key they pinned themselves, not one the log supplies.

## Status

Pre-1.0: the interface can change in any 0.x release. It is a research prototype and has had no independent review;
please do not rely on it to protect real data. It comes with no warranty (Apache-2.0).

## Security

Do not open a public issue for a security problem. Report it privately through the contact form at
<https://entropa.space/contact> and say "security report" in the message.

Licensed under Apache-2.0.
