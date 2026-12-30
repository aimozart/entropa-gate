# Verifying a ledger yourself

Three steps. They need no network and no account. The commands below were run on a local build; **no signed release exists yet**, so a published program, a signed manifest and a key fingerprint are placeholders until the project publishes them. An early node build (0.2.0, 2026-11-18, node and witness, with checksums) is on GitHub; it is not signed with a release key and does not contain the verify program described here. [evidence: stage record, not published]

## What you need

- The ledger copy (`ledger.tar` from the explorer bundle) and the public key of its signer (printed on the explorer page and in its data file). [evidence: docs/evidence/ls2/]
- The verify program, `entropa-mockview`, a single executable of about 3 MB for 64-bit Linux with glibc 2.34 or newer. [evidence: stage record, not published] Until a signed release exists, build it from source (you need git, rustup from https://rustup.rs and, on Ubuntu, the package `build-essential`): in a clone of the repository run `cargo fetch --locked` once, then `cargo build --release --locked --offline -p entropa-mockview`; the program is then `target/release/entropa-mockview`.

## The steps

1. **Check the program** before you run it: compare its sha256 with the signed manifest, and check the signature with the release public key (fingerprint obtained from a second place). The manifest tool is `entropa-release verify`, and `minisign` verifies the separate signature for people who prefer a common tool. [evidence: docs/evidence/s2e/]
2. **Unpack the ledger**: `mkdir led && tar -xf ledger.tar -C led`. The archive holds exactly three files: a marker file, the records and the checkpoints; it never holds a key. [evidence: docs/evidence/ls2/]
3. **Verify**: `entropa-mockview verify led PUBLIC_KEY_HEX`. It prints `OK records=N checkpoints=N` when every record and every checkpoint post-quantum (PQC, ML-DSA-65, NIST FIPS 204) signature verifies, followed by `Verified against log key FINGERPRINT`, the fingerprint of the key you gave (compare it with the one you expect), and a short refusal with a non-zero exit status otherwise. [evidence: crates/mockview/src/main.rs, docs/evidence/ls2small/real-1k.txt]

## What it checks, and what it does not

- It checks that every record and checkpoint was signed by the key you gave it and that the checkpoints match the records. It refuses a changed record, value or signature, a wrong key and a path with no ledger. A checkpoint line written another way (extra spacing, another field order, escaped letters), or extra spacing or a missing final newline in an anchor file, is accepted, because the content read is the same. [evidence: docs/evidence/public/container-verify.txt]
- It does not see records removed from the end together with the checkpoints that cover them: a ledger cut back to an earlier checkpoint verifies, with a smaller record count. Until a known gap is closed (see the known limits), it also cannot by itself show records left out or put in another order before the node signed again: compare with a count and root kept elsewhere. Keep the record count and last checkpoint of a verdict you rely on, and compare a later copy against them. [evidence: crates/mockview/tests/cut_back.rs]
- It works on read-only media and needs no write access to the folder. [evidence: docs/evidence/ro-verify/]
- It does not tell you that the key belongs to who you think, that the program is honest unless you checked its signature, or that the traffic was real: the demo traffic is generated. [evidence: stage record, not published]

## Checking an exported bundle

An exported bundle is one JSON file (at most 5 MiB). It is checked offline, without a key file:

```
entropa-mockview verify-bundle FILE --log-key FINGERPRINT --witness-pins PINS
```

- `FINGERPRINT` is the 16-character name of the log key you expect, obtained from somewhere other than the bundle. Without `--log-key` the bundle is checked against the key it carries itself, and the output says that key was not pinned. [evidence: crates/mockview/tests/verify_bundle.rs]
- `PINS` is a file of witness keys you trust, each obtained from that witness's operator and not from the bundle: `{"witnesses":[{"key_id":"...","pubkey_hex":"..."}]}`. `key_id` is the BLAKE3 hash of the key bytes in lower-case hex. A file holds 1 to 16 keys; the order has no meaning; a repeated key, a wrong `key_id` or any other field is refused. It needs `--log-key`. [evidence: crates/ledger/tests/witness_pins.rs]
- With a pin file the output counts the statements of your witnesses (once per key and checkpoint, for this log), counts the other statements listed, and names by fingerprint each pinned key with no counted statement. Without one, the witness count is only what the bundle claims. [evidence: crates/mockview/tests/verify_bundle.rs]
- Exit codes: 0 verified, 1 refused (one fixed sentence on the error output), 2 wrong arguments. A statement that does not verify under the key it names, or that names no checkpoint of the bundle, refuses the whole bundle. [evidence: crates/mockview/tests/verify_bundle.rs, crates/ledger/tests/witness_pins.rs]
- What it does not tell you: a bundle cut back to an earlier checkpoint, with the later statements left out, still verifies; a pin file knows nothing of a witness key that was rotated or revoked; and it cannot show that a witness is independent of the log's operator. [evidence: crates/mockview/tests/cut_back.rs]

## Timing

- On one developer machine, a 1,000-record ledger verifies in about a quarter of a second; a 10,000-record ledger in about two and a half seconds. [evidence: docs/evidence/ls2small/real-1k.txt, docs/evidence/ls2tar/real-10k.txt]
