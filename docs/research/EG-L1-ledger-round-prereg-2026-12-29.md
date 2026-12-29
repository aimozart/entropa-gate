# Sealed ledger tamper round L1: pre-registration (written 2026-12-29 before any run)

Author: Spock. Never seen by the builders. The set stays in the private sealed folder; only its hash and class counts are here.

- Runner: crates/gate/tests/ledger_round.rs with the second-ledger operations (b3319dc8b), schema ledger-tamper-v1. Run ONCE on a fresh release build of main after the splice runner merges.
- Set sha256: `4a55b39758038d5b61928826cbcc0a015c0e44c7f2506ad5a261a19d6c53bf03`; 23 records per ledger.
- Counts: 271 cases; control 3, delete_anchor 12, delete_checkpoints 12, delete_records 12, drop_line 14, dup_line 14, edges 24, flip_anchor 22, flip_checkpoints 22, flip_records 22, insert_anchor 12, insert_checkpoints 12, insert_records 12, replace_fork 3, replace_other 3, splice_fork 14, splice_other 14, swap_lines 14, truncate_anchor 10, truncate_checkpoints 10, truncate_records 10
- Rule behind every expectation: `check --anchor` with a signed anchor taken before the change refuses ANY changed byte, line or file, including a lost or added final newline. Only the three untouched controls are accepted.
- BINDING BAR: zero changed ledgers or anchors accepted, in every class. A refused control is reported and means the run proves nothing.
- Forecast: accepted wrongly 0 to 2; if any, at the edges (an extra or missing final newline or space in the anchor file or at the end of a log). Controls 3 of 3 accepted.
- A wrong acceptance is reported as a failure, then judged: product bug, or a harmless byte the rule should have allowed. The bar does not move.
- If the runner stops on a malformed or no-change case before printing a result, that case is removed by id, recorded, and the run repeated with a new report path.
- Limits: sampled places, not every byte; does not test an attacker who holds the node key and replaces the anchor too. Spent after one complete run.

## Amendment 1 (2026-12-29, before any run of the set)
The gate's test build turns on a test-only ledger feature (sync-seam) that refuses to compile without debug assertions, so a plain release build of this runner is impossible. The run uses the release profile with CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true. The binary tested is therefore optimised, but it is not bit for bit the shipped release build. Set, hash, bar and forecast are unchanged.
