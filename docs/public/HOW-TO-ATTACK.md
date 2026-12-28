# How to attack this project

This is a research prototype with no independent review. Attempts to break it are welcome. Attack your own copy, with keys and
data you made yourself: this page does not cover any running service.

## Where to look
- [KNOWN-LIMITS.md](KNOWN-LIMITS.md): what is already known to fail or is not covered. [evidence: docs/public/KNOWN-LIMITS.md]
- [RESULTS.md](RESULTS.md): the measured runs, failed bars first. [evidence: docs/public/RESULTS.md]
- [THREAT-MODEL.md](THREAT-MODEL.md): what the design tries to hold against, and what it does not. [evidence: docs/public/THREAT-MODEL.md]

## The sealed-set method
The measured results come from rounds run like this:
1. A set of cases is written, with the bars it must meet, before the run.
2. The file's SHA-256 is recorded, and the runner refuses a file with another hash.
3. The set is run once against frozen code. Nothing is tuned after the run.
4. The counts are reported, failed bars included. A used set is spent and is never measured again. [evidence: docs/results/results.json, crates/egress/src/bin/eg1g-eval.rs]

The limit that matters most: those sets were written by us. A set written by somebody else is worth more than another of ours.

To try your own egress cases, write a JSON file with schema `eg-devg-v1` (the fields are read in
`crates/egress/src/bin/eg1g-eval.rs`) and run it. The output is counts and case ids:

```sh
cargo run --release -p entropa-egress --bin eg1g-eval -- dev-eval --file YOUR_SET.json --sha "$(sha256sum YOUR_SET.json | cut -c1-64)" --detail
```

## Fuzz targets
The fuzz targets are in `crates/<name>/fuzz/fuzz_targets`. They need a nightly Rust toolchain and `cargo-fuzz`:

```sh
cd crates/tokens
cargo +nightly fuzz list
cargo +nightly fuzz run token_verify -- -max_total_time=300 -rss_limit_mb=4096
```

Where a target has seeds in `fuzz/seeds/<target>`, give a working directory first and the seeds second, so the seeds are not
written to: `mkdir -p fuzz/corpus/c_chain && cargo +nightly fuzz run c_chain fuzz/corpus/c_chain fuzz/seeds/c_chain`. `scripts/fuzz.sh` runs a crate's targets
inside the development container. A short run that finds nothing shows little.

## What counts as a finding
A crash, a hang, or an input that is accepted when the documents say it is refused; a secret that leaves past the egress guard
in a way not already listed; a changed ledger, bundle or token that still verifies. A repeat of a listed failure is welcome as
a reproduction but is not a new finding.

## How findings are handled
A report from outside is treated like one we find ourselves: it is reproduced as a failing test before anything is changed, then
fixed, or written into KNOWN-LIMITS.md if it is not fixed. A failed bar stays in the published results. Fixing a case does not
change what an earlier run measured, and a bar is not lowered to make a result pass.

## How to report
Do not open a public issue for a security problem. See [SECURITY.md](../../SECURITY.md).
