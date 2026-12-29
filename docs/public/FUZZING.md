# Fuzzing: budgets and results

One rotation of the fuzz targets, one target at a time with 4 workers, on the main branch at commit `12f894851`. A budget of
4 CPU-hours is one hour of wall time. **29 of 42 entries have run** (state of 2026-12-29 11:06). The rest are listed as not run. The main branch has gained targets since; they are not in this table.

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
| mcp | line_pump | 4 | 3625 s | 728,876,127 | no crash |
| mcp | tool_args | 4 | 3628 s | 1,181,579,469 | no crash |
| egress | decide_request | 4 | 3611 s | 3,411,999 | no crash |
| tokens | token_verify | 4 | 3625 s | 15,443,604 | no crash |
| tokens | c_chain | 4 | 3609 s | 877,036 | no crash |
| tokens | canon_parse | 4 | 3628 s | 283,362,217 | no crash |
| witness | statement_verify | 4 | 3631 s | 1,067,081,091 | no crash |
| approvals | event_decode | 2 | 1810 s | 612,265,675 | no crash |
| approvals | replay_events | 2 | 1812 s | 572,652 | no crash |
| check | check_inputs | 2 | 1812 s | 480,615,447 | no crash |
| core | decode_record | 2 | 1811 s | 43,069,680 | no crash |
| core | receipt_json | 2 | 1811 s | 969,784,099 | no crash |
| council | event_decode | 2 | 253 s | 2,581,218 | harness fault (3) |
| council | session_apply | 2 | 1811 s | 3,982,964 | no crash |
| council | carryover | 2 | 1809 s | 364,992,841 | no crash |
| council | memory_search | 2 | 1810 s | 97,813,322 | no crash |
| egress | views_spans | 2 | 1811 s | 23,149,518 | no crash |
| egress | detect_scan | 2 | 1821 s | 4,164,121 | no crash |
| egress | policy_parse | 2 | 1810 s | 135,140,384 | no crash |
| gate | gate_inputs | 2 | 1809 s | 42,020,225 | no crash |
| kms | spki_parse | 2 | 1808 s | 170,890,592 | no crash |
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
3. `council event_decode`: the target's own check searched the output for a text that a valid input can hold, and stopped on
   such an input after 4 minutes. **That entry does not count.** This was found by reading the saved input and the check, not by
   running it again; the corrected check is not yet on the main branch. [evidence: crates/council/fuzz/fuzz_targets/event_decode.rs, docs/results/fuzz-rotation-20261228.tsv]

## Reading this

- "No crash" means no panic, abort or memory error in the time given. It is not a proof that there is none. [evidence: docs/public/HOW-TO-ATTACK.md]
- Execution counts differ by several orders of magnitude between targets: a slow target has explored far less. [evidence: docs/results/fuzz-rotation-20261228.tsv]
- Coverage reached is not reported: the results file holds no coverage figure. [evidence: docs/results/fuzz-rotation-20261228.tsv]

How to run a target: [HOW-TO-ATTACK.md](HOW-TO-ATTACK.md).
