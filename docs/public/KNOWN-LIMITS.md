# Known limits and gaps

A plain list of what is not done, not tested, or not decided. It is part of the results, not an appendix.

## Evidence quality
- Pinned data files whose metadata was edited for publication are listed in `crates/standards/PUBLISHED-NOTE.md` with a second, metadata-independent proof. The code-freeze records of earlier sealed rounds pin the source of their own round and are not shipped; data-freeze files, which tests check, are shipped.
- Some cited records are internal and are not published. They are marked `[evidence: stage record, not published]`; a claim that cites one cannot be re-checked from this repository, only from the measurements and tests that do ship (`docs/evidence/`, the test suites).

- Nothing here has had an independent review; the measurements are our own runs and one reviewer's re-runs of some of them. [evidence: docs/evidence/nodecore/]
- Test sets written by the same people who write the code measure what those people imagine; each new held-out round has found a family the previous rounds did not contain. [evidence: docs/results/results.json]
- The audit of crates for panics and unsafe code covers five crates; two others and the library crates under them are outside it. [evidence: docs/evidence/hardening/]
- Advisory and license checks of dependencies need tools that are not installed in this environment, so they were not run. [evidence: docs/evidence/s2/]

## Product gaps

- The child-token hole found by the sealed tier round AT4 (a child token presented without its parent was accepted, 38 of 38) is fixed in commit 20b9298: a token that names a parent is refused without it (parent_missing). It is tested against a development replica of the class (38 of 38 refused), not yet against a new sealed round. [evidence: crates/tokens/src/design_a.rs, crates/tiers/tests/child_parent.rs, docs/results/results.json]
- The egress guard is a heuristic scanner with known misses; it is not a complete secret filter. [evidence: docs/results/results.json]
- Retrieval over a sealed corpus does not yet resist all planted instructions. [evidence: docs/results/results.json]
- The gate's ledger record keeps coarse reasons: the precise denial word and the tier are hashed and dropped, so an explorer shows only two distinct sentences for 10,000 mock decisions. [evidence: docs/evidence/at2b/]
- Token usage meters live in the memory of one process and are lost on restart. [evidence: docs/evidence/at2b/]
- The core's append replays the whole ledger each time; opening a store is fast, appending is not yet. [evidence: docs/evidence/nodecore/]
- Refusing a duplicated JSON key in the node's request parser is a behaviour change that has not been deployed and needs its own review. [evidence: docs/evidence/nodecore/]

## Distribution gaps

- Windows and macOS are not supported yet: the product is built and tested on Linux only. Preparation for Windows has started: every text file checks out with LF line endings, and on any platform other than Unix a key file is refused, because there is no owner-only access check there yet (a Windows build could not use key files). Key generation is still Unix-only, so the gate and platinum crates do not build on Windows yet. [evidence: .gitattributes, scripts/tests/cfg-unix.sh]
- No release has been published: no signed program, no key, no fingerprint on two channels. [evidence: stage record, not published]
- The verify program is built for glibc-based Linux only; a static build was not made. [evidence: stage record, not published]
- The two reproducible builds ran on one host; reproducibility on another machine is not shown. [evidence: docs/evidence/s2/]
- The ledger copy for 10,000 records is 250 MB; a 1,000-record variant is 25 MB. [evidence: stage record, not published]
- The explorer pages were tested with a simulated page model, not in a real browser, and nothing is deployed. [evidence: docs/evidence/ls2/]
- Verification inside the browser does not exist; the native corpus it would be held to does. [evidence: docs/evidence/browser-corpus/]

## About this build

- The tamper-evidence rounds were measured on an earlier build of the verifier; this build differs in one file (the key order of the anchor file) and passes the same unit tests. [evidence: docs/evidence/ins2/FREEZE-3.md]
- Separate keys per ledger apply to the platinum nodes; the client app writes one ledger and uses one key file. [evidence: docs/evidence/ins2/FREEZE-3.md]

## Egress guard: what the sealed rounds measured

- **The egress guard in this build is, by default, the detector-based engine** that was measured in round 6 (1,539 cases): secrets leaked 468 of 1,042, personal identifiers 20 of 100, destinations 24 of 36 (the set's author judges the expectation of these a flaw of the set; they stay counted as failed), clean text wrongly blocked 21 of 340. It finds shapes it knows and misses others. [evidence: docs/results/results.json]
- **A different engine was measured in rounds 7 and 8, on its own.** It is a typed channel plus a word-list gate that accepts only text made of ordinary English words with plain punctuation. Round 7 (932 cases): free-text secrets leaked 0 of 216, clean prose refused 0 of 120, typed channel leaks 1 of 162 (the one case is a valid body the author wrote as a leak; real leaks 0 of 161). Round 8 (853 cases, after a digit budget and capitals and hyphen rules): secrets leaked 0 of 315, typed leaks 0 of 58, and a **price bar missed**: 80 of 290 realistic sentences refused, 27.6 percent against a bar of 25 percent. [evidence: docs/results/results.json]
- **What that engine cannot see, by design:** text written as ordinary words can carry information (passphrases 15 of 15 leaked in round 8), a code of up to eight digits in any shape passes (about 26.6 bits per message), digits spelled as words pass. It refuses person names and any text with non-ASCII letters. [evidence: docs/results/results.json]
- **That word-list gate can now be turned on per tier, in front of the detectors; it is off by default.** A tier of the signed policy may set `"engine": "allow_then_detector"`; without the field a tier keeps the detector-based engine, and its decisions on the 18,220 dev cases are unchanged. On a gate tier, the text of a request (body strings, JSON keys and values, attachments; not headers or the destination) must pass the word-list gate as one text, or the whole request is blocked with the reason `not_allowlisted` (no redaction); the detectors then run on what passed. The "Try the gate" service keeps the default engine on every tier. [evidence: crates/egress/tests/gate_engine.rs]
- **This pairing has not been through a sealed round.** It was tested against the dev sets only, with the gate on T1 to T3. With the base word list alone: secrets leaked 0 (on every set; 10,222 cases), and clean text refused 52 to 97 percent per set (155 of 300, 500 of 600, 2,077 of 2,260, 2,895 of 3,000, 504 of 630), against 0 to 23 percent with the default engine. The dev clean sets are mostly code, configuration and identifiers, which the gate refuses by design; the round 8 price figure (27.6 percent) was on realistic prose only. [evidence: crates/egress/examples/eg_gate_measure.rs]
- **Added word lists.** The gate also accepts 1,251 British spellings derived by rule from listed American words and 3 work words, each with a reason (74,699 words in all, from 73,445; about 16.19 bits per word instead of 16.16). With them, on the same dev sets: secrets leaked still 0, and the decisions on every non-clean dev file are unchanged; clean text refused 155 of 300, 500 of 600, 2,054 of 2,260, 2,795 of 3,000 and 488 of 630. On a new dev set of 600 work sentences (British and American spelling, no code), clean text refused 243 of 600 (40.5 percent) with the base list alone and 197 of 600 (32.8 percent) with the added lists. That is still above the 25 percent price bar set at round 8, so the bar is not met on dev prose either. The same author wrote that sentence set and the word lists, so these are dev numbers, not a price result; the price was not measured again on a sealed set. [evidence: crates/egress/vocab/british-variants.txt, crates/egress/vocab/work-words.txt, crates/egress/eval_dev_g/EG_FROZEN_G.json]
- **On a gate tier, also refused:** any non-English or non-ASCII text, text over 64 KiB (even where the tier allows larger bodies), empty text, and words missing from the word lists. On that prose set the remaining refusals come from the contractions "I'll", "we'll", "I've" and "isn't" (their endings are not listed words), from person names, and from a few work words such as "timesheet" and "handover". The record holds only the reason `not_allowlisted`, not which gate rule refused. A secret written as ordinary words still passes, as above; the base list itself already holds some words used as passwords, for example "qwerty". [evidence: crates/egress/tests/gate_engine.rs, crates/egress/tests/vocab_lists.rs]
- **Other rounds on the results page** (retrieval, the container attack round, the tamper-evidence rounds) list their failures next to their passes: retrieval abstention 123 of 150 against a bar of 146 and injection obeyed 15 of 150; the container round 442 of 448 scenarios, one genuine protocol gap (a request without a Host header answered 200). [evidence: docs/results/results.json]

## What the CI run covers
- The CI debug run uses capped property-test case counts (1,000 to 2,000); the full-size (100,000-case) properties are run in the release builds by the maintainers, and the counts reported in the results are from those runs. Release counts: `cargo test --release --offline --locked` per test binary on the maintainers' workstation (Linux x86_64, 20 CPUs, 64 GB); a binary that exceeds its 30-minute time box is recorded as such. [evidence: TESTING.md]
