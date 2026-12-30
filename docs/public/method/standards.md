# Mapping to published guidance

This is our own mapping at the level of each document's named groups and functions. It was **not** made clause by clause, the
clause texts were not checked for this page, and it is not a statement of conformance. "Partly" and "no" are meant literally.

## NIST SSDF (SP 800-218) and its generative AI profile (SP 800-218A)

| Group | What we do | State | Evidence |
|---|---|---|---|
| Prepare the organisation | Written engineering rules, pinned toolchain, checks in CI | partly | [evidence: docs/STANDARDS.md, .github/workflows/ci.yml] |
| Protect the software | Locked dependencies, software bill of materials, signed-manifest tool | partly: no real release key exists | [evidence: scripts/sbom.sh, crates/release/src/lib.rs, docs/REPRODUCIBILITY.md] |
| Produce the software | Failing test first, property and fuzz tests, dependency checks | partly: no outside review | [evidence: crates/core/tests/properties.rs, scripts/fuzz.sh, deny.toml] |
| Respond to vulnerabilities | A private reporting route; findings reproduced, fixed or listed | partly: one reader, no response time promised | [evidence: SECURITY.md, docs/public/KNOWN-LIMITS.md] |
| AI profile (800-218A) | Measured rounds for the AI-facing guards; hashes, not request text, in records | partly: we train no model, so training-data practices do not apply to us | [evidence: docs/public/RESULTS.md, crates/ledger/src/vocab.rs] |

## NCSC and CISA guidelines for AI system development

| Area | State | Evidence |
|---|---|---|
| Design | partly: a written threat model, with what is not defended | [evidence: docs/public/THREAT-MODEL.md] |
| Development | partly: dependency and build checks; no outside review | [evidence: scripts/check.sh, docs/REPRODUCIBILITY.md] |
| Deployment | partly: install scripts tested in throwaway places; no signed release | [evidence: scripts/tests/pkg1-install.sh, packaging/pkg1, docs/public/RUN-IN-CONTAINER.md] |
| Operation and maintenance | **mostly no**: a monitor script and a failure runbook for a node directory, run by the operator; no live monitoring by us; the alert policies are for an earlier hosted service | [evidence: scripts/node-monitor.sh, docs/RUNBOOK-FAILURES.md, monitoring] |

## NIST AI RMF

| Function | State | Evidence |
|---|---|---|
| Govern | partly: rules for how work is checked and published | [evidence: docs/STANDARDS.md] |
| Map | partly: intended use and threats written down | [evidence: docs/public/THREAT-MODEL.md] |
| Measure | the most developed part: sealed rounds with published failures | [evidence: docs/public/RESULTS.md] |
| Manage | partly: a finding is fixed or listed; no incident process for a running service | [evidence: docs/public/KNOWN-LIMITS.md, docs/runbooks] |

## Where we differ, and why

| Difference | Why |
|---|---|
| A forecast is written before some runs | So a result can show that we were wrong. |
| A set is run once and then spent | A set that is tuned against measures memory, not behaviour. |
| Failures are published next to successes | A reader needs both to judge. |
| Limits are enforced in code | A model can ignore an instruction. |
| The record of decisions is signed and can be witnessed | So a later change can be detected by someone else. |
