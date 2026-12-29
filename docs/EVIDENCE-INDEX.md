# Evidence index (one row per stage; all dates 2026-10-20)
Each stage was built on its own working branch off the previous one. "Red" is the failing run before the fix; "green" the passing run. Counts are `cargo test --workspace` totals (default / all-features where both were recorded). Heads are the accepted commits.

| Stage | Head | What it proved | Red evidence | Green / check evidence | Tests (passed/failed/ignored) |
|---|---|---|---|---|---|
| Baseline | 53581a2 | the reviewer's starting point: signer trait, entropa-kms, real KMS vector | in git history (red then green commits) | the cost notes | 244/0/4 |
| S0 audit | 61b8cae | 3 real gaps in KmsSigner and checkpoint_with, fixed | named in docs/AUDIT-S0.md (the raw red output is in the session transcript, not saved as a file: a gap) | docs/AUDIT-S0.md | 251/0/4 |
| S0b standards | 6a2125e | tooling harness, 11 advisories fixed, mutation 195/196, coverage, fuzz, F4 found | mutation first run in docs/evidence/s0b-mutants-fuzz.txt | s0b-check.txt, s0b-coverage.txt, s0b-mutants-fuzz.txt, docs/AUDIT-STANDARDS.md | 264/0/4 |
| S0d record encoding | 5fadc9f | F4 fixed: record format v2, injective and canonical | s0d-red.txt | s0d-green.txt, s0d-check.txt, s0d-mutants.txt, s0d-gen-vectors.py | 278/0/4 |
| S1 AWS KMS client | ad42f61 | real client behind feature `aws`; live test passed (1 GetPublicKey + 3 Sign, about $0.00006) | s1-red.txt | s1-check.txt, s1-cargo-tree.txt, s1-live-test.txt | 278 / 289 |
| S0c1 Stripe removal | a546174 | 8 approved files removed, log tier unchanged | s0c1-red.txt | s0c1-check.txt, s0c1-before.txt, s0c1-after.txt | 249 / 260 |
| S0e release prep | 9d30972 | core+kms publishable, dry-run ok, semver report, release workflow (not run) | n/a (no new behavior; checks) | s0e-check.txt, s0e-dry-run.txt, s0e-package-lists.txt, s0e-semver-checks-forced.txt | 251 / 262 |
| S0c2 billing remnants | 712e83c | billing concept removed from the log tier, dead links fixed | s0c2-red.txt | s0c2-check.txt, s0c2-grep.txt, s0c2-before.txt | 249 / 260 |
| S0c3 Paxel-ready | e39fa52 | true counts, labelled vectors, secret scan, rewritten docs | n/a (docs and scripts) | s0c3-count-tests.txt, s0c3-secret-scan.txt, s0c3-check.txt | 249 / 260 |
| S0g receipt index | (this branch) | verify_receipt binds index and tree size to the proof (RFC 6962/9162), ADR 0016 | s0g-red.txt | s0g-check.txt, s0g-count-tests.txt | 258 / 269 |
| S2b MCP tests | (this branch) | entropa-mcp stubs and 49 contract tests; rmcp 3.6.0 pinned | s2b-red.txt (47 red, reason 'not yet implemented') | s2b-tooling.txt, s2b-rmcp-smoke.txt | 49 contract tests |
| S2c MCP server | (this branch) | entropa-mcp implemented on rmcp 3.6.0; all S2b tests green | s2b-red.txt | s2c-check.txt, s2c-count-tests.txt, s2c-cargo-tree.txt | 310 / 321 |
| S2d MCP hardening | (this branch) | 1 MiB bounded line pump; argument and line-pump fuzz targets | s2d-red.txt | s2d-check.txt, s2d-fuzz.txt, s2d-count-tests.txt | 316 / 327 |
| S2e MCP tooling | (this branch) | mutation 151/156 viable caught on entropa-mcp; coverage; survivors triaged | s2e-mutants-first-run.txt | s2e-mutants-final.txt, s2e-coverage.txt, s2e-check.txt, s2e-count-tests.txt | 332 / 343 |
| S2f MCP real-client test | (this branch) | procedure, .mcp.json and fixtures for the owner's real Claude Code run (NOT RUN) | n/a | s2f-preflight.txt, s2f-check.txt | unchanged |
| S2g hook design | (this branch) | the agent guard design and 28 tests (24 red); NOT enabled | s2g-red.txt | s2g-tooling.txt | red by design |
| S2h hook implementation | (this branch) | the agent guard implemented until the S2g tests are green (no S2g test edited); NOT enabled | s2g-red.txt | s2h-green.txt, s2h-real-binary.txt, s2h-check.txt, s2h-count-tests.txt | 363 / 374 |
| S3a approvals design | (this branch) | signed approval records and gate: design, threats, 20-row test plan | n/a (docs) | docs/ARCHITECTURE-APPROVALS.md | unchanged |
| S3b approvals tests | (this branch) | entropa-approvals stubs and 25 contract tests; 23 red | s3b-red.txt | s3b-tooling.txt | red by design |
| S3c approvals implementation | (this branch) | entropa-approvals green; attestation = direction only; mutation 132/133; fuzz clean | s3b-red.txt, s3c-red.txt | s3c-check.txt, s3c-count-tests.txt, s3c-mutants-final.txt, s3c-fuzz.txt | 401 / 412 |
| S4b Cedar tests | (this branch) | ADR 0018, entropa-policy stubs and 21 tests (19 red), reference Cedar schema and policies | s4b-red.txt | s4b-tooling.txt, docs/adr/0018 | red by design |
| S4c Cedar implementation | (this branch) | entropa-policy green; role from the actor directory, which carries no signature; fail closed; approvals key-order fix | s4b-red.txt | s4c-check.txt, s4c-count-tests.txt, s4c-mutants-fuzz.txt | 442 default |
| S4d policy hardening | (this branch) | request-trusting engine behind off-by-default feature; new_bound | s4d-red-mutants.txt | s4d-check.txt, s4d-count-tests.txt | see file |
| S2i hook heredocs | (this branch) | heredoc/here-string/continuation handling, nothing hidden; false positives on replay 6/32 to 0/32; fuzz clean | s2i-red.txt | s2i-green.txt, s2i-replay.txt, s2i-fuzz.txt, s2i-check.txt | 370 / 381 |
| S2j hook audit order | (this branch) | audit seal and verifier independent of serde_json key order | s2j-red-and-trial.txt | s2j-check.txt, s2j-count-tests.txt | see file |
| S4a Cedar design | (this branch) | Cedar + approvals gate combination, AgentCore mapping, 14-row test plan; design only | n/a (docs) | docs/ARCHITECTURE-CEDAR.md | unchanged |
| S4e integration | (this branch) | S4d + S2j + S4a merged; trial log copy verifies under combined build | s4e-trial-verify.txt | s4e-check.txt, s4e-count-tests.txt | 450 / 461 |
| S2k hook mutation | (this branch) | whole-hook mutation clean except 44 documented equivalents; R5; dash-c fixes | s2k-mutants-run1.txt | s2k-mutants-final.txt, s2k-bash-paths-final.txt, s2k-equivalent-mutants.md, s2k-check.txt, s2k-count-tests.txt | 477 / 488 |
| S2l hook launchers | (this branch) | xargs/parallel/watch/find -exec classified as the program they run | s2l-red.txt | s2l-mutants.txt, s2l-check.txt, s2l-count-tests.txt | 484 / 495 |
| S2m hook launchers 2 | (this branch) | setsid/ionice/taskset/chrt/flock/script/nsenter/unshare/chroot/systemd-run/su/runuser/at/batch | s2m-red.txt | s2m-mutants.txt, s2m-check.txt, s2m-count-tests.txt | 490 / 501 |
| S0h container limits | (this branch) | in_dev hard limits; alloc bomb killed at 512m; fork bomb stopped | s0h-red.txt | s0h-check.txt, s0h-count-tests.txt, docs/DEV-CONTAINER-LIMITS.md | 450 / 461 |
| S5a Azure witness design | (this branch) | design doc only; prices from the Azure API; evidence-capture plan; nothing created | n/a (docs) | docs/ARCHITECTURE-WITNESS.md, the cost notes | n/a |
| S4f integration | (this branch) | S2m (carries S2k, S2l) + S0h + S5a merged; STAGES.md plan additions | s4f-trial-verify.txt | s4f-check.txt, s4f-count-tests.txt | 490 / 501 |
| S2n hook interpreters | (this branch) | more launchers, R6 inline interpreter code, trial triage | s2n-red.txt | s2n-mutants-bash.txt, s2n-check.txt, s2n-count-tests.txt, hook-trial-triage.md | 502 / 513 |
| S5b witness tests | (this branch) | entropa-witness stubs and 32 tests (28 red), independent golden vectors | s5b-red.txt | s5b-tooling.txt, docs/ARCHITECTURE-WITNESS.md | red by design |
| S5c witness implementation | (this branch) | entropa-witness green; sign-then-swap; fuzz clean; mutation 89/89 | s5b-red.txt | s5c-check.txt, s5c-count-tests.txt, s5c-fuzz.txt, s5c-mutants.txt | 527 / 538 |
| S11a AWS+GCP showcase design | (this branch) | design doc only; unit costs from the AWS Price List; nothing created | n/a (docs) | docs/ARCHITECTURE-AWS-SHOWCASE.md, the cost notes | n/a |
| S11b-prep Bedrock probe | (this branch) | one-call Bedrock probe script, offline tests, runbook; not run | s11b-prep-red.txt | s11b-prep-green.txt, docs/runbooks/bedrock-probe.md | 10 python tests |
| S11c-fix probe diagnostics | (this branch) | independent SigV4 vectors for model ids with ':', header error type, masked message | s11c-fix-red.txt | s11c-fix-green.txt, s11c-fix-check.txt | 18 python tests |
| S4g integration | (this branch) | S2n + S5c + S11a + S11c-fix merged | s4g-trial-verify.txt | s4g-check.txt, s4g-count-tests.txt | 539 / 550 |
| S7a explorer design | (this branch) | public no-login explorer design, GCP cost (unverified list prices), website migration plan; nothing created | n/a (docs) | docs/ARCHITECTURE-EXPLORER.md, the cost notes | n/a |
| S7b ledger tests | (this branch) | entropa-ledger stubs and 36 tests (32 red), independent golden vectors | s7b-red.txt | s7b-tooling.txt, docs/ARCHITECTURE-EXPLORER.md | red by design |
| S7c ledger implementation | (this branch) | entropa-ledger green; compact receipts; real-crate generator; fuzz clean; mutation 12 equivalents | s7b-red.txt | s7c-check.txt, s7c-count-tests.txt, s7c-fuzz.txt, s7c-mutants*.txt, s7c-equivalent-mutants.md | 588 / 599 |
| S7d explorer API tests | (this branch) | entropa-explorer stubs; 33 red for 'not yet implemented', guards green; golden from independent generator | s7d-red.txt | s7d-tooling.txt, s7d-gen-golden.py | see s7d-tooling.txt |
| S0i mutation speed | (this branch) | jobs 4 + light test mode; ledger 37 -> 16 min | s0i-red.txt | s0i-green.txt, s0i-timing-tests.txt, s0i-mutants-ledger.txt, docs/DEV-CONTAINER-LIMITS.md | 49 ledger tests, 11 script checks |
| S7e explorer API | (this branch) | entropa-explorer green; fuzz clean; mutation 0 missed; two approved test edits | s7d-red.txt (red stage) | s7e-check.txt, s7e-count-tests.txt, s7e-fuzz.txt, s7e-mutants-run1.txt, s7e-mutants-run2.txt, s7e-test-edits.diff | 636 / 647 |
| S12a council design | (this branch) | ARCHITECTURE-COUNCIL.md; secret scan clean; npm retry; probe estimate model-aware; model rules recorded | s12a-retry-red.txt, s12a-probe-red.txt, s12a-probe-red2.txt, s12a-probe-red3.txt | s12a-retry-green.txt, s12a-probe-green*.txt, s12a-secret-scan.txt, s12a-check.txt | see s12a-check.txt |
| S12b council core tests | (this branch) | entropa-council + entropa-synthetic stubs; 72 red for 'not yet implemented', 8 green; P0 tests; independent vectors | s12b-red.txt | s12b-tooling.txt, s12b-gen-vectors.py | 636 default (rest of workspace) |
| S12c council core green | (this branch) | entropa-council + entropa-synthetic implemented; carry-over; algorithm agility; Cedar replay; fuzz clean; mutation 1 equivalent | s12b-red.txt, s12c-carryover-red.txt, s12c-alg-red.txt | s12c-check.txt, s12c-count-tests.txt, s12c-fuzz.txt, s12c-mutants-run1.txt, s12c-mutants-run2.txt, s12c-mutants-run3-synthetic.txt, s12c-equivalent-mutants.md, s12c-e5-bite.txt, s12c-m1-diff.txt, s12c-replay-cedar-bite.txt, s12c-vectors-diff.txt | 753 / 764 |
| S0j public-readiness | (this branch) | public .gitignore baseline; vendored hash-pinned preflight required in check.sh; PREFLIGHT PASS | s0j-red.txt | s0j-bite.txt, s0j-docker-shim.txt, s0j-check.txt | see s0j-check.txt |
| S12d-a decision-memory design | (this branch) | ARCHITECTURE-MEMORY.md; prices per option; D1-D10 | none (docs only) | s12d-a-check.txt | see s12d-a-check.txt |

Decisions with outcomes: the decision records. AI session log: the decision records. ADRs: docs/adr/. Findings: docs/AUDIT-S0.md, docs/AUDIT-STANDARDS.md. Known gaps: S0 red outputs not saved as files; the fuzz corpus commit 97f34f9 stays in history (ADR 0015); the release workflow and CI have never run on GitHub.
| S12d-b memory index red tests | (this branch) | 26 red tests for the lexical index, hashes, harness, planted suite and two events; stubs | s12d-b-red.txt | s12d-b-tooling.txt, s12d-b-gen-vectors.py | 96 existing council tests green |
