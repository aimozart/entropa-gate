# Fuzzing: budgets and results

One rotation of the fuzz targets, one target at a time with 4 workers, on the main branch at commit `12f894851`. A budget of
4 CPU-hours is one hour of wall time. **8 of 42 entries have run.** The rest are listed as not run.

| Crate | Target | Budget (CPU-h) | Ran | Executions | Outcome |
|---|---|---|---|---|---|
| witness | request_decode | 4 | 3638 s | 1,189,567,963 | no crash |
| ledger | raw_reader | 2 | 1920 s | 61,821,908 | no crash |
| ledger | bundle_verify | 4 | 3636 s | 322,556 | no crash |
| witness | cosign_structured | 4 | 2 s | 2 | harness fault (1) |
| witnessd | http_request | 4 | 3627 s | 1,104,427 | no crash |
| try-http | try_request | 4 | 3665 s | 476,134 | harness fault (2) |
| contact | contact_submit | 4 | 3634 s | 1,448,872,843 | no crash |
| explorer | request | 4 | 3632 s | 613,890,968 | no crash |
| mcp | line_pump | 4 | not run yet | | |
| mcp | tool_args | 4 | not run yet | | |
| egress | decide_request | 4 | not run yet | | |
| tokens | token_verify | 4 | not run yet | | |
| tokens | c_chain | 4 | not run yet | | |
| tokens | canon_parse | 4 | not run yet | | |
| witness | statement_verify | 4 | not run yet | | |
| approvals | event_decode | 2 | not run yet | | |
| approvals | replay_events | 2 | not run yet | | |
| check | check_inputs | 2 | not run yet | | |
| core | decode_record | 2 | not run yet | | |
| core | receipt_json | 2 | not run yet | | |
| council | event_decode | 2 | not run yet | | |
| council | session_apply | 2 | not run yet | | |
| council | carryover | 2 | not run yet | | |
| council | memory_search | 2 | not run yet | | |
| egress | views_spans | 2 | not run yet | | |
| egress | detect_scan | 2 | not run yet | | |
| egress | policy_parse | 2 | not run yet | | |
| gate | gate_inputs | 2 | not run yet | | |
| kms | spki_parse | 2 | not run yet | | |
| ledger | event_decode | 2 | not run yet | | |
| pack | manifest | 2 | not run yet | | |
| platinum | lease_ops | 2 | not run yet | | |
| policy | policy_load | 2 | not run yet | | |
| policy | request_builder | 2 | not run yet | | |
| policy | record_decode | 2 | not run yet | | |
| standards | search_query | 2 | not run yet | | |
| standards | text_tokens | 2 | not run yet | | |
| standards | seal_open | 2 | not run yet | | |
| standards | tool_call | 2 | not run yet | | |
| tiers | tier_record | 2 | not run yet | | |
| witness | anchor_decode | 2 | not run yet | | |
| witness | cosign_structured (again, repaired harness) | 4 | not run yet | | |

Every crash file so far came from a fault in a test harness, not in the code under test:

1. `witness cosign_structured`: the harness ran the witness clock far before the time stamps of its own checkpoints, so it
   stopped on its first inputs. **That entry tested nothing.** The harness is repaired and the target is queued again.
   [evidence: crates/witness/fuzz/fuzz_targets/cosign_structured.rs, docs/results/fuzz-rotation-20261228.tsv]
2. `try-http try_request`: the harness picked a port that something else on the machine could hold, and then failed to start
   its server. The three saved inputs replay clean. The cause was reproduced by holding the port, and seen in later runs with
   the start-up logged; the logs of the run in the table do not record it. With the repaired harness, two further one-hour
   runs wrote no crash file. [evidence: scripts/fuzz-checks/try-request-port.sh, docs/results/fuzz-rotation-20261228.tsv]

## Reading this

- "No crash" means no panic, abort or memory error in the time given. It is not a proof that there is none. [evidence: docs/public/HOW-TO-ATTACK.md]
- Execution counts differ by several orders of magnitude between targets: a slow target has explored far less. [evidence: docs/results/fuzz-rotation-20261228.tsv]
- Coverage reached is not reported: the results file holds no coverage figure. [evidence: docs/results/fuzz-rotation-20261228.tsv]

How to run a target: [HOW-TO-ATTACK.md](HOW-TO-ATTACK.md).
