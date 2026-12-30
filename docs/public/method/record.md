# The record chain

```mermaid
flowchart LR
  E[Event: closed codes and hashes] --> L[Record: a leaf in a Merkle tree]
  L --> C[Checkpoint: size, root, time, counter, previous checkpoint's digest, ML-DSA-65 signature]
  C --> W[Witness: checks it extends what it saw last, then signs a statement]
  C --> O[Offline verifier]
  W --> O
```

| Link | What it gives | What it does not give | Evidence |
|---|---|---|---|
| Event | Fixed lists of kinds and decisions; labels and reasons from fixed lists or the owner's defined words; prompts and answers are hashed and dropped, the owner's short descriptions are stored. | A hash of a guessable input can be checked by guessing. | [evidence: crates/ledger/src/vocab.rs, docs/public/KNOWN-LIMITS.md] |
| Merkle tree | Proof that a record is in the log, and that a later log extends an earlier one. | Nothing about whether the recorded decision was right. | [evidence: crates/core/src/merkle.rs, crates/core/tests/properties.rs] |
| Checkpoint | Signed; from version 2 each one names a counter and the digest of the one before, so checkpoints form a hash chain. | Whoever holds the signing key can sign another history. | [evidence: crates/core/src/anchor.rs, crates/core/tests/anchor.rs] |
| Witness | A second signer that refuses a history that does not extend the last one it accepted. | The first checkpoint is taken on trust; a witness that loses or is given old state forgets. | [evidence: crates/witness/tests/protocol.rs, docs/public/KNOWN-LIMITS.md] |
| Verifier | A changed record is refused, and so is one removed from under the checkpoints as signed; records left out before a writer built before 30 December 2026 signed again show only against an anchor kept from then. | Newest records cut off together with their checkpoints verify as a shorter log. | [evidence: crates/ledger/tests/bundle.rs, docs/public/THREAT-MODEL.md] |
