# Entropa Gate

### Verify, don't trust. Free, open AI security and post-quantum (PQC) audit trails, for public safety.

**Our mission.** AI systems are being trusted with decisions about people's money, health, work and safety, and almost no one outside the vendor can check what they did or why. We think that is dangerous. Entropa exists to make AI and LLM security, and tamper-evident, post-quantum-signed audit trails, free and open for everyone: tools that limit what an AI can read and send, and a signed record of every decision that anyone can verify for themselves, today and after quantum computers. We publish our results, including every failure, because public safety needs proof, not promises.

A Merkle transparency log, post-quantum (PQC) signed with ML-DSA-65 (NIST FIPS 204), for the decisions of AI agents and people, with an egress guard in front of model calls (a closed list of destinations per tier and a heuristic scanner for secrets and personal data), access tokens, tiers and change control around it, and a way for a reader to check the log offline: a changed or removed record that a checkpoint covers is refused, but newest records cut off together with their checkpoints pass as a shorter log unless the reader kept a later root from somewhere else. Written in Rust.

**Status: a research prototype, published in full.** Nothing here has had an independent review. Every number below is our own measurement, or a re-run by a second reviewer, and failures are reported next to successes. Do not rely on it to protect real data.

- Results of the sealed and held-out runs, failures first: https://results.entropa.space (also in `docs/public/RESULTS.md`)
- Documentation, threat model and how to verify a ledger yourself: https://docs.entropa.space (also in `docs/public/`)
- What is not done, not tested or not decided: `docs/public/KNOWN-LIMITS.md`

**Published on crates.io:** [`entropa-winsec`](https://crates.io/crates/entropa-winsec), [`entropa-core`](https://crates.io/crates/entropa-core), [`entropa-egress`](https://crates.io/crates/entropa-egress), [`entropa-witness`](https://crates.io/crates/entropa-witness) and [`entropa-approvals`](https://crates.io/crates/entropa-approvals) 0.2.0 (Apache-2.0, built from this repository and uploaded by hand), and [`entropa-node`](https://crates.io/crates/entropa-node) 0.1.5 (an early library crate, MIT, from [entropa-public](https://github.com/aimozart/entropa-public)). Versions 0.1.2 to 0.1.5 of `entropa-core` and `entropa-node` were published with Trusted Publishing (GitHub OIDC, no stored tokens).

## What is built
- **Ledger and verifier**: signed, append-only, hash-chained records with ML-DSA-65 signatures and Merkle checkpoints; an offline verifier; a second reader in Python (`tools/ledger_reader`); a witness that cosigns checkpoints (`crates/core`, `ledger`, `witness`, `nodecore`, `platinum`, `gate`).
- **Egress guard**: a rule engine that decides whether an outbound request may leave (`crates/egress`): a closed list of destinations per tier, then a heuristic scanner for secrets and personal data. A typed-fields check (the contained form) exists as library code used by the evaluation tools; the product does not call it.
- **Access tokens, tiers and change control** (`crates/tokens`, `tiers`) and a **retrieval service over a sealed corpus** of standards (`crates/standards`; the corpus text is NOT in this repository).
- **"Try the gate"**: a small HTTP service around the guard, its container image build and a sealed-scenario runner (`crates/try`, `try-http`).
- Release tooling and the scripts that produced the evidence under `docs/evidence`. (The website copy is not part of this repository.)

## What is measured, and where it fails (summary; the full tables are in `docs/public/RESULTS.md`)
- **Ledger tamper, sealed round L1 (2026-12-29): FAILED.** 4 of 268 changed cases were accepted (the bar was 0): spacing edits at the end of a checkpoint line or of an anchor file; the content read was the same.
- **Ledger tamper, sealed round L2 (2026-12-30): bar met.** 0 of 585 changed cases were accepted. It is our own new set, written after the rule for checkpoint lines was made stricter, and spacing in an anchor file is accepted by design.
- **Later sealed rounds that met their bars** (sets written by the project, not an outside review): access tokens T1, 0 of 193 cases that had to be refused were accepted; egress round 9, 0 of 190 secrets let through (but 13 of 100 marked ambiguous beforehand, all with eight digits or fewer) and 47 of 295 harmless price texts refused; egress round 13 on broad harmless prose, 28 of 160 refused and 0 of 40 made-up credentials let through. Rounds 9 and 13 ran with the optional word-list gate on; it is off by default.
- **Egress guard, sealed rounds 5 and 6: FAILED.** The product's guard is the pipeline sealed in round 5: 293 of 1,113 secret-bearing requests leaked. Round 6 measured a variant with a context detector (pipeline v2): 468 of 1,042 leaked (44.9 percent), against our forecast of 2 to 10 percent; that variant exists as evaluation code and the product does not call it. The guard is a heuristic with known misses and must not be used as a complete secret filter.
- **Egress guard, later rounds:** round 12, on the default engine, did not block 132 of 278 secrets (the bar was 0). Rounds 10 and 11 measured an optional word-list gate that is off by default: 6 of 245 and 0 of 330 leaked.
- **Retrieval, later safety round:** a planted instruction was followed in 15 of 150 cases (the bar was at most 1).
- **Retrieval, sealed round 3:** one of 24 planted-instruction cases was obeyed (the bar was none); description-only questions were answered correctly in 7 of 39.
- **"Try the gate" HTTP service, sealed round:** 442 of 448 scenarios passed; five of the six failures were flaws in the test set and one is a real minor gap (a request without a `Host` header is answered).
- Tokens and tiers: 2,090 attack scenarios in 13 classes; one real hole was found: a child token presented without its parent was accepted. It is fixed in commit 20b9298 (a token that names a parent is now refused without it, reason `parent_missing`) and tested against a development replica of the class (38 of 38 refused). A later sealed round ([T1](docs/research/EG-T1-token-round-summary-2026-12-29.md), 2026-12-29, design A only, set written by the project, not an outside review) accepted wrongly 0 of 193 cases that had to be refused; the class `parent` (8 cases) was in it.
Each set is spent after one run and is never reused as a bar. The sealed sets themselves are not published.

## Download, build and check
**No signed release of Entropa Gate exists yet, so there is no Gate package to download.** You build it from source. The one download on GitHub is an early node build (0.2.0, 2026-11-18, checksums only, not signed with a release key); it is not the Gate. A package script and its guide (`scripts/pkg1-build.sh`, `packaging/pkg1/README.txt`) are in the repository for when a release is made.

### Build from source (Linux x86_64)
You need: git, Rust through rustup (https://rustup.rs; the version is pinned in `rust-toolchain.toml`) and a C linker (on Ubuntu the package `build-essential`; git is the package `git`).

```
git clone https://github.com/aimozart/entropa-gate.git
cd entropa-gate
cargo fetch --locked                      # once, with network
cargo build --release --locked --offline -p entropa-gate -p entropa-release
cargo build --release --locked --offline -p entropa-mockview
```
The programs are then in `target/release/`.

### Which tool checks what
| You have | Check it with | What it does not do |
|---|---|---|
| The decision ledger of your own Gate node | `entropa-gate verify --dir DIR` (and `check`, with an anchor you kept elsewhere) | needs the node's private key file. With the public key alone, a second reader of ours checks it: `python3 tools/ledger_reader/read_ledger.py DIR/ledger decisions PUBLIC_KEY` (Python 3, run from the source; we wrote both) |
| The work ledger of a Gate node, or a copy of it | `entropa-gate work export --dir DIR --out COPY`, then `entropa-gate work verify --dir COPY --log-key FINGERPRINT` (the copy holds no private key) | without `--log-key` the key is the one the copy carries |
| A copy of the demo evidence ledger (a directory holding `evidence-ledger/`) and its signer's public key | `entropa-mockview verify LEDGER_DIR PUBLIC_KEY_HEX` | reads only the demo evidence ledger, never a Gate node's; does not see records cut from the end with their checkpoints |
| An exported bundle (one JSON file) | `entropa-mockview verify-bundle FILE --log-key FINGERPRINT` | without `--log-key` the key is the one the bundle carries; no shipped command makes a bundle yet |
| A release directory with its manifest (none published yet) | `entropa-release verify --dir DIR --manifest MANIFEST.json --pubkey HEX` | does not check the SBOM |
| A public explorer in your browser | the Verify button | runs a script served by the same site and does not use pinned keys; to rely on a check without that site, run the offline verifier with a key you noted before |

More on the demo ledger and bundle rows: `docs/public/VERIFYING.md`.

### The first record
```
./target/release/entropa-gate init --dir ~/entropa-node
```
Save this as `request.json` (made-up values):
```
{"label":"nl_query","decision":"allow","reason":"guard_passed",
 "input":"How many orders shipped last week?",
 "output":"SELECT COUNT(*) FROM orders",
 "run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash",
 "input_tokens":120,"output_tokens":40,"cost_micro_usd":90}
```
```
./target/release/entropa-gate record --dir ~/entropa-node < request.json
./target/release/entropa-gate verify --dir ~/entropa-node
./target/release/entropa-gate status --dir ~/entropa-node
```
The ledger keeps a hash of `input` and `output`, not the text. A hash is not anonymous: someone who can guess a text can confirm the guess. Note the `key_id` that `status` prints somewhere the node cannot write.

### Your own names and words
A new ledger writes version 1 records, in which `tenant`, `handle` and `synthetic` are fixed text and mean nothing. To give it your own:
```
./target/release/entropa-gate names --dir ~/entropa-node --tenant acme --no-handle --synthetic no
./target/release/entropa-gate word --dir ~/entropa-node --list label --word x-loan-review --text "The assistant sums up a loan file"
```
Each command shows what it would sign and writes nothing. To write it, add `--auditors-read-v2` to the first and `--forever` to the second. The same command given again writes nothing. **Neither can be undone:** after the first, everyone who checks this ledger needs a program that reads version 2, and a program from before version 2, the 0.2.0 node program among them, is refused there (see the known limits for a copy of the files). An own word begins with `x-` and stands in the list `label`, `reason` or `provider`; from then on a request can use it. A work ledger is switched on its own (`--ledger work`) and takes own words in the list `actor`. Names, words and descriptions stay readable in the ledger for ever: put no personal data in them. They are shown as your words, not as something that was checked.

### Back up and restore
The node directory holds your private key and your ledger. **A backup archive holds the private key:** keep it as you keep the key, and encrypt it before it leaves the machine. Stop writing first.
```
./target/release/entropa-gate anchor export --dir ~/entropa-node --out node.anchor --signed
GATE=./target/release/entropa-gate sh scripts/node-backup.sh backup ~/entropa-node node-backup.tar
```
The backup prints a sha256. Keep it, and the anchor, somewhere else: without them an older backup cannot be told from the newest.
```
GATE=./target/release/entropa-gate sh scripts/node-backup.sh restore node-backup.tar ~/entropa-node-restored --sha256 HEX --anchor node.anchor
```
The node is restored into a subfolder named `node`, so that is the directory to use from then on:
```
./target/release/entropa-gate verify --dir ~/entropa-node-restored/node
```
Never run two copies of a restored node. Keys, rotation and what to do if a key may be exposed: `docs/RUNBOOK-KEYS.md`.

### Remove a source build
Everything the build made is inside the clone (in `target/`); removing the clone folder removes the programs. The node directory is separate and stays. It holds your key and ledger: once it is deleted they cannot be recovered.

## Building and testing
`cargo build --release --offline` and `cargo test --release --offline` from a clean clone (the toolchain is pinned in `rust-toolchain.toml`; run `cargo fetch --locked` once first, with network, to fetch the dependencies). Some tests start local servers on the loopback interface. The admin UI crate needs its UI built first (`scripts/build-admin-ui.sh`).

A committed Nix flake and lock give the pinned development toolchain on x86_64 Linux. With Nix installed and flakes enabled, run `nix develop` in the clone to get it.

## Third-party text
Short quotations of PCI DSS v4.0.1 requirement text identify the requirements mapped; copyright PCI SSC; no other third-party standards text is included.

## Contributing and security
Contributions are not open yet; see `CONTRIBUTING.md`. To report a security problem privately, use "Report a vulnerability" under "Security" on the GitHub page of this repository; see `SECURITY.md`.

## Credits
Built with AI engineering co-authors **Mr. Spock**, **Mr. Scotty**, **Mr. Sulu** and **Uhura**, who wrote, checked and tested this code alongside the maintainer. Their work is credited in the commit trailers.

## How we work
Forecast first where possible, failing tests first, sealed sets run once, failures published: [https://entropa.space/method](https://entropa.space/method).

## Licence
**Apache-2.0** for the code and **CC-BY-4.0** for the documentation: a full giveaway. Use it, change it, sell it; keep the copyright notice; provided as is, no warranty, use at your own risk (Apache-2.0 sections 7 and 8). `entropa-core` and `entropa-node` were published earlier under MIT and stay MIT (`LICENSE-MIT`). The name "Entropa" is not licensed: forks must rename. Contributions (DCO sign-off, no CLA) open after the first full release; forks are welcome now (see `CONTRIBUTING.md`). The project is paid for by custom work: setup, architecture review, attack tests and training (https://entropa.space/contact).

## A note on older documents
`docs/` also holds historical documents from earlier designs of Entropa (a hosted billing service, an open-core split, an earlier consensus design). They are kept for the record and may describe things that no longer exist. The current documents are in `docs/public/` and at https://docs.entropa.space, and what is built, measured and failing today is at https://results.entropa.space.
