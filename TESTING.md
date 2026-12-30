# Testing

## True counts (2026-10-20)
Produced by `scripts/count-tests.sh` (it runs `cargo test --workspace --locked` in Docker, default and `--all-features`, and sums the `test result:` lines). Output saved in `docs/evidence/s0c3-count-tests.txt`.

| Build | Passed | Failed | Ignored |
|---|---|---|---|
| default features | 502 | 0 | 4 |
| `--all-features` (adds the AWS client tests) | 513 | 0 | 5 |

Per crate (default features): entropa_api 129, entropa_core 70 (69 unit plus 1 README doc test), entropa_kms 17 (16 unit plus 1 README doc test), `aws_kms_vector` 3, `nist_kat` 5, `properties` 6, `record_encoding` 12, `transparency_log_prototype` 16; the agent guard (28 S2g tests plus 1 added, 2 path unit tests; implemented in S2h); entropa-approvals (events 5, flow 14, log 4, attestation_scope 2, boundaries 10, static guards 2); entropa-mcp: `entropa_mcp` unit 8 (rate limiter 3, bounded line pump 4, outcome helper 1), `mutation_gaps` 12, `head_and_checkpoint` 13, `receipt_and_explain` 13, `records_hostile_rate` 15, `protocol` 11 (real binary over stdio), `static_checks` 2. The ignored ones are 4 slow real-scale benchmarks in entropa-core and, with `--all-features`, the live AWS KMS test (`aws_live`, needs credentials and `ENTROPA_KMS_KEY_ID`; it ran once on 2026-10-20: a stage record (not published)).

## Why a file count undercounts this repository
Most tests are co-located with the code in `#[cfg(test)] mod tests` blocks (30 source files), which is the idiomatic Rust layout. A tool that only counts files under `tests/` sees 6 integration files and misses the other ~200 tests. Tests have not been moved to be counted. Do not estimate coverage from file names or `grep '#\[test\]'`: the grep also counts tests that only compile with a feature or inside `proptest!` macros, so it will not equal the run. Use the command below.

## What CI runs, and where the reported counts come from
The CI debug run uses capped property-test case counts (1,000 to 2,000); the full-size (100,000-case) properties are run in the release builds by the maintainers, and the counts reported in the results are from those runs.
Where the release counts come from: `cargo test --release --offline --locked`, run for each test binary separately (30 minutes at most per binary, 6 GB memory cap) with the property tests at their default size, on the maintainers' workstation (Linux x86_64, 20 CPUs, 64 GB of memory); a binary that exceeds its time box is recorded as such, not as a pass. Some intermediate re-runs of single crates, listed in the evidence folders, used reduced counts and say so in their files. CI also requires the tools the tests use (`ENTROPA_REQUIRE_TOOLS=1`: node and minisign are in the dev image), so a missing tool fails a test instead of skipping it.

## Commands
```
./scripts/count-tests.sh      # true counts, per crate and total, both builds
./scripts/check.sh            # the whole gate: fmt, clippy (default + all-features), tests, doc, cargo-deny, cargo-audit, site links
./scripts/coverage.sh         # line coverage (cargo-llvm-cov); October 2026: core and kms 89-100%; no current figure, see below
./scripts/mutants.sh          # mutation testing on entropa-core, entropa-kms and entropa-mcp (results below)
./scripts/fuzz.sh decode_record 60   # fuzz smoke; targets: decode_record, receipt_json
./scripts/secret-scan.sh      # gitleaks over the tree and full history
```

Mutation results. entropa-core and entropa-kms on main, 2026-12-28: 490 changes, 366 caught, 94 missed, 28 did not build, 2 ran out of time (85 of the 94 are in cloud key code that this run does not compile, so they were not tested either way; 9 are in core, two of those in a test helper). In October 2026 the same two crates showed 195 of 196 viable caught. entropa-mcp: 151 of 156 viable caught, 4 documented survivors (an earlier run, not repeated since). Every finished nightly run of the CI job for mutation testing and fuzz smoke since at least 2026-12-09 has failed, and the fuzz smoke steps behind the mutation step did not run then. The nightly coverage job fails too (seen 2026-12-28: no profile can be merged), so there is no current coverage figure. Neither is yet repaired.
Everything runs in Docker (`tools/Dockerfile.dev`); Rust and Node are not installed on the build PC. Containers carry hard limits (24g memory, 12 CPUs, 4096 processes by default, overridable) and mutation runs use `--jobs 2 --timeout 30`: see docs/DEV-CONTAINER-LIMITS.md; `scripts/tests/container-limits.sh` proves them.

## Kinds of tests
- Unit tests next to the code, written red first (evidence of each red run is under `docs/evidence/`).
- Known-answer vectors: NIST ACVP ML-DSA-65 (`crates/core/tests/nist_kat.rs`), the captured AWS KMS vector, and the record v2 golden vectors (all public test data, see the `tests/vectors/` READMEs).
- Property tests (proptest) for Merkle proofs, receipts, record uniqueness and canonical form.
- Fuzz targets for the record decoder and receipt JSON; mutation testing on the core and kms crates.
- Snapshot tests for the JSON contract of the ingest/export API (`crates/api/tests`).
