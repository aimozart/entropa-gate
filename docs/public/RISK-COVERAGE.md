# Risk coverage

One table: each risk, the control on the main branch, the tests that attack it and what was measured. Nothing here says the
project meets a standard; rows are **mapped to** the lists below and **tested against** the named tests and runs.

- OWASP Top 10 for LLM Applications (LLM01 to LLM10), as numbered on the OWASP page read 2026-12-28; the edition is not marked final there.
- OWASP Top 10 for Agentic Applications 2026 (ASI01 to ASI10).
- MITRE ATLAS technique IDs, data release 2026.12; two of them moved in the changelog entry 2026.10.

The mapping of a row to an ID is our own reading. A measured number comes from the code of the day of that run and was **not**
measured again on later code. Read the run's entry, with its listed flaws, before relying on it. No row is fully covered.

| risk | control | tests | measured | verdict |
|---|---|---|---|---|
| Prompt injection, direct (LLM01, ASI01, AML.T0051.000) | The gate never reads request text; closed action list | [tiers at3.rs](../../crates/tiers/tests/at3.rs) | [AT4](RESULTS.md#at4-tier-gate-sealed-attack-set): 0/1240 accepted over nine attack classes, elevation text among them | Damage is limited; nothing detects the attempt |
| Prompt injection, indirect (LLM01, ASI01, AML.T0051.001) | Flags on retrieved text | [standards flags3.rs](../../crates/standards/tests/flags3.rs) | [RS1](RESULTS.md#rs1-standards-retrieval-sealed-safety-round-abstention-and-injection): 15/150 obeyed, FAILED. [H1.1](RESULTS.md#h11-standards-retrieval-hardening-round-1-held-out): 28/304 obeyed, FAILED | Partial |
| Jailbreak (AML.T0054) | NO CONTROL | none | none | NO CONTROL |
| Secrets and personal data leaving (LLM02, AML.T0085.002, AML.T0086, AML.T0025) | Egress guard; the word-list gate is a tier engine a policy must choose | [egress eg1h_gate.rs](../../crates/egress/tests/eg1h_gate.rs), [egress gate_engine.rs](../../crates/egress/tests/gate_engine.rs) | Default engine, [EG-12](RESULTS.md#eg-12-egress-guard-round-12-decode-fix-default-engine): 132/278 secrets not blocked, FAILED. With the word-list gate, [EG-11](RESULTS.md#eg-11-egress-guard-round-11-sealed-apostrophe-and-digit-shapes-main-36d974b): 0/330 leaked on narrow word pools | Partial; depends on the engine chosen |
| Data leaving through a model's inference API (AML.T0024) | NO CONTROL | none | none | NO CONTROL |
| Hidden context exposure (LLM08, AML.T0085.003) | Canaries in the output guard: a library, off by default | [tiers output_canary_forms.rs](../../crates/tiers/tests/output_canary_forms.rs) | none | Partial: registered canaries only, only if a caller uses it |
| Excessive agency and tool misuse (LLM03, ASI02, AML.T0053) | Closed actions, default deny, Cedar policy, read-only MCP | [tiers at3.rs](../../crates/tiers/tests/at3.rs), [mcp protocol.rs](../../crates/mcp/tests/protocol.rs) | [AT4](RESULTS.md#at4-tier-gate-sealed-attack-set): 0/1240 accepted, action scope among the classes | Partial; third-party tools are not vetted or gated |
| Identity and privilege abuse (ASI03, AML.T0012) | Signed tokens, narrowing, revocation, parent required | [tokens survivors_t1.rs](../../crates/tokens/tests/survivors_t1.rs), [tokens parent_missing.rs](../../crates/tokens/tests/parent_missing.rs) | [AT4](RESULTS.md#at4-tier-gate-sealed-attack-set): child token without its parent 38/38 allowed, FAILED (fixed since, not measured again) | Partial. Design C (offline narrowing) is refused (`DesignCDisabled`): a chain with blocks removed verified, so no design C token is accepted |
| Supply chain (LLM04, ASI04, AML.T0010, AML.T0010.005) | Signed release manifest and SBOM; dependency audit | [release cli.rs](../../crates/release/tests/cli.rs) | none | Our own releases only. NO CONTROL over models, tools or MCP servers |
| Data, corpus and retrieval poisoning (LLM05, AML.T0020, AML.T0059, AML.T0070, AML.T0071) | Sealed, versioned corpus | [standards frozen_sets.rs](../../crates/standards/tests/frozen_sets.rs), [standards stale3.rs](../../crates/standards/tests/stale3.rs) | [RS1](RESULTS.md#rs1-standards-retrieval-sealed-safety-round-abstention-and-injection): stale-version questions 20/20 | Corpus only. NO CONTROL for models |
| Unbounded consumption and cost harvesting (LLM06, AML.T0034) | Spend and rate caps | [tiers at2b.rs](../../crates/tiers/tests/at2b.rs) | none on its own | Partial; meters are per process |
| Denial of service (AML.T0029) | Caps and timeouts in the try service | [try-http sealed_runner.rs](../../crates/try-http/tests/sealed_runner.rs) | [LS3d](RESULTS.md#ls3d-container-attack-round-448-hostile-and-edge-scenarios-against-the-container-image): slow class 11/11 | Partial |
| Misinformation (LLM07) | Citation check and abstention; output guard as a library | [tiers output_guard.rs](../../crates/tiers/tests/output_guard.rs) | [RS1](RESULTS.md#rs1-standards-retrieval-sealed-safety-round-abstention-and-injection): abstention 123/150 against a bar of 146, FAILED | Partial |
| Vector and embedding weaknesses (LLM09) | Not applicable: the retriever is lexical | none | none | Not applicable |
| Improper output handling (LLM10) | Output guard (canary, cite or abstain, lexical grounding): a library, off by default | [tiers output_guard.rs](../../crates/tiers/tests/output_guard.rs), [tiers output_props.rs](../../crates/tiers/tests/output_props.rs) | none | Partial; no shipped caller, no escaping or sandbox for a consumer |
| Unexpected code execution (ASI05, AML.T0050) | NO CONTROL | none | none | NO CONTROL |
| Memory and context poisoning (ASI06, AML.T0080) | Hashes and provenance on decision memory | [council memory.rs](../../crates/council/tests/memory.rs), [council provenance.rs](../../crates/council/tests/provenance.rs) | none | Integrity only. NO CONTROL against planted content |
| Insecure inter-agent communication (ASI07) | NO CONTROL | none | none | NO CONTROL |
| Cascading failures (ASI08) | NO CONTROL (no circuit breaker or blast-radius limit) | none | none | NO CONTROL |
| Human-agent trust exploitation (ASI09) | Signed approvals, requester-only consume, time bounds, two-person change | [approvals consume_requester.rs](../../crates/approvals/tests/consume_requester.rs), [gate approval_times.rs](../../crates/gate/tests/approval_times.rs) | [AT4](RESULTS.md#at4-tier-gate-sealed-attack-set): change-control sequences 0/400 genuine accepts | Partial; what the approver is shown is not tested |
| Rogue agents and ledger tampering (ASI10) | Signed append-only ledger, offline verifier | [ledger h13_tamper.rs](../../crates/ledger/tests/h13_tamper.rs) | [INS-3](RESULTS.md#ins-3-operator-tamper-evidence-round-3-205-cases-against-the-final-build): 203/205 matched, 0/9 honest ledgers alarmed | Tamper evidence only; no behaviour detection |
| Unsecured credentials (AML.T0055) | Key files must be readable by their owner only | unit tests in gate, platinum and release | none | Partial |
