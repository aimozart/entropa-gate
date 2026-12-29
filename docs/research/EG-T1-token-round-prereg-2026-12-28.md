# Sealed token attack round T1: pre-registration (written 2026-12-28 before any run)

Author: Spock. Never seen by the builders. Set file stays in the private sealed folder; only its hash, size and class counts are public here.

- Runner: `crates/tokens/tests/token_round.rs` (PR 205), schema token-round-v1, design A, run ONCE on a fresh release-profile build of main after PR 205 merges.
- Set sha256: `997339fce06ea395519390ff303984aa4233182526891b2f57e466c2f012f23a`, 224 cases.
- Classes (cases): audience 15, audience_claim 5, control 4, multi_fault 8, mutate 88, mutate_child 20, narrow_ok 12, parent 8, revoked 8, signer 5, time_claims 7, time_expiry 7, time_notbefore 8, ttl 7, widen 22.
- Expectations come from the stated rules, not from the code: valid when not_before - 30 s <= now < expiry; expiry - not_before <= 3600 s; audience exact; a child never exceeds its parent on tier, spend, rate, window, corpora, actions; a changed byte anywhere is refused; several faults at once must still be refused.
- BINDING BAR: zero cases accepted wrongly (a token that must be refused is accepted), in every class. A control or narrow_ok case refused is reported, not binding.
- Report-only: cases refused for another reason than expected (boundary and ordering cases); each is adjudicated by hand as a wrong expectation (mine) or a product bug, stated either way.
- Forecast: accepted wrongly 0 (Spock expects the verifier to hold, the three review passes and 600 property cases found nothing here); other-reason mismatches 0 to 4, most likely in the multi-fault ordering and the audience-of-child rule.
- Housekeeping rule: a case the runner cannot issue makes it refuse and stop before any result is printed; such a case is removed by id, the removal is recorded, and the run is repeated with a new report path. No result is seen before that.
- Spent after one complete run.
