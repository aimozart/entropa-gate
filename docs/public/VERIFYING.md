# Verifying a ledger yourself

Three steps. They need no network and no account. The commands below were run on a local build; **no signed release exists yet**, so a published program, a signed manifest and a key fingerprint are placeholders until the project publishes them. An early node build (0.2.0, 2026-11-18, node and witness, with checksums) is on GitHub; it is not signed with a release key and does not contain the verify program described here. [evidence: stage record, not published]

## What you need

- The ledger copy (`ledger.tar` from the explorer bundle) and the public key of its signer (printed on the explorer page and in its data file). [evidence: docs/evidence/ls2/]
- The verify program, `entropa-mockview`, a single executable of about 3 MB for 64-bit Linux with glibc 2.34 or newer. [evidence: stage record, not published] Until a signed release exists, build it from source (you need git, rustup from https://rustup.rs and, on Ubuntu, the package `build-essential`): in a clone of the repository run `cargo fetch --locked` once, then `cargo build --release --locked --offline -p entropa-mockview`; the program is then `target/release/entropa-mockview`.

## The steps

1. **Check the program** before you run it: compare its sha256 with the signed manifest, and check the signature with the release public key (fingerprint obtained from a second place). The manifest tool is `entropa-release verify`, and `minisign` verifies the separate signature for people who prefer a common tool. The two are not equally strong for a check years from now, see below. [evidence: docs/evidence/s2e/]
2. **Unpack the ledger**: `mkdir led && tar -xf ledger.tar -C led`. The archive holds exactly three files: a marker file, the records and the checkpoints; it never holds a key. [evidence: docs/evidence/ls2/]
3. **Verify**: `entropa-mockview verify led PUBLIC_KEY_HEX`. It prints `OK records=N checkpoints=N` when every record and every checkpoint post-quantum (PQC, ML-DSA-65, NIST FIPS 204) signature verifies, followed by `Verified against log key FINGERPRINT`, the fingerprint of the key you gave (compare it with the one you expect), and a short refusal with a non-zero exit status otherwise. [evidence: crates/mockview/src/main.rs, docs/evidence/ls2small/real-1k.txt]

## Checking a release years from now

- `minisign` signs with Ed25519, a classical signature, over the file `SHA256SUMS`. The signed manifest `MANIFEST.json` and the ledgers use ML-DSA-65, which is post-quantum. Whoever has a large enough quantum computer one day can work out an Ed25519 private key from its public key, and then sign a changed package as if it were an old one. So the longer ago a release was made, the less a `minisign` signature alone shows. [evidence: docs/RELEASE-KEY-STEPS.md, crates/release/src/lib.rs]
- For such a check use the manifest: `entropa-release verify` with the ML-DSA key, by a program you have from elsewhere than the package. `install.sh` checks only the `minisign` signature when it is given that key and finds `minisign`. [evidence: packaging/pkg1/install.sh]
- Neither signature says when it was made. The sha256 of a package, noted today where nobody can change it, shows later that a file is the same one, whatever becomes of the keys. [evidence: docs/RELEASE-KEY-STEPS.md]

## What it checks, and what it does not

- It checks that every record and checkpoint was signed by the key you gave it and that the checkpoints match the records. It refuses a changed byte anywhere in the records or the checkpoints, a wrong key and a path with no ledger. An anchor file, and the checkpoints inside a bundle, are read by their values: extra spacing there, or a missing final newline in an anchor file, is accepted, because the content read is the same. [evidence: docs/evidence/public/container-verify.txt, crates/nodecore/tests/changed_byte.rs]
- It does not see records removed from the end together with the checkpoints that cover them: a ledger cut back to an earlier checkpoint verifies, with a smaller record count. Writers built before 30 December 2026 did not check who signed the last checkpoint; a ledger from before is checked against an anchor or a size and root noted then. Keep the record count and last checkpoint of a verdict you rely on, and compare a later copy against them. [evidence: crates/mockview/tests/cut_back.rs]
- It works on read-only media and needs no write access to the folder. [evidence: docs/evidence/ro-verify/]
- It does not tell you that the key belongs to who you think, that the program is honest unless you checked its signature, or that the traffic was real: the demo traffic is generated. [evidence: stage record, not published]

## A ledger you keep yourself, with names of your own

`entropa-gate verify --dir NODE_DIR` checks the decision ledger of a node, `entropa-gate work verify --dir NODE_DIR` its work ledger. Both read records of version 1 and of version 2; the program of the steps above reads version 1 only. For a ledger with version 2 records they print one more line: the names in force, the key they were signed with, and "not checked". [evidence: crates/gate/tests/owner_names.rs]

- **Names, own words and descriptions are the key holder's words.** The signature shows that the holder of the key wrote them, not that they are true. An own word always begins with `x-`. [evidence: crates/ledger/tests/event_v2.rs]
- Version 1 records say nothing about their owner: their tenant, handle and `synthetic: true` are fixed text of the program. [evidence: docs/public/KNOWN-LIMITS.md]
- **A second opinion.** `python3 tools/ledger_reader/read_ledger.py LEDGER_FOLDER decisions|work PUBLIC_KEY` reads the same ledgers with none of our Rust code: it is written from [the page with the exact bytes](../LEDGER-FORMAT.md) and the published specifications, and needs only Python 3. It says what it read, what it checked and what it did not. We wrote both, so a mistake in the page itself would be in both. On our machine it read 765 records and their 765 checkpoints in 12 seconds. [evidence: crates/gate/tests/independent_reader.rs]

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
