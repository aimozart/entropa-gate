# Sealed ledger tamper round L1: result (one run, 2026-12-29 3:53 AM Phoenix)

**BINDING BAR NOT MET.** The bar was zero changed ledgers or anchors accepted. 4 of the 268 changed cases were accepted; 264 were refused. All 3 untouched controls were accepted, so the run counts. Forecast was 0 to 2 wrong acceptances, at the edges: the place was right, the number was too low.

- Build: main d7e38e48f, fresh clone, release profile with debug assertions on (amendment 1). Set sha256 4a55b39758038d5b61928826cbcc0a015c0e44c7f2506ad5a261a19d6c53bf03. Report sha256 9a24d0a3e577b8b9a0493a7bd1774b58458cbe81dc24bf63d35dc81a0781427d (EG-L1-report.json, counts and case ids only). The runner's four own tests passed first. The set is SPENT.
- Every class other than "edges" (19 of the 20 classes of changed cases): 0 accepted wrongly. Edges: 4 of 24.

## The four cases (three different edits)
| Case | File | Edit |
|---|---|---|
| L1-129 | checkpoints.log | a space added before the final newline |
| L1-190, L1-192 | anchor file | the final newline removed (two operations, the same resulting file) |
| L1-194 | anchor file | a space added before the final newline |

## Judgement (after the run; it does not change the result)
- Cause, read in the code: a checkpoint line and an anchor file are parsed as JSON, and JSON ignores spacing outside its values (crates/ledger/src/raw.rs parse_checkpoint_text; crates/gate/src/check.rs load_anchors). The program reads the same signed content. No record, count, time, key or signature differed in these four cases.
- Severity: LOW. No false history was accepted. What is wrong is the statement "a changed byte is refused": it holds for the values, not for spacing in checkpoint lines and anchor files. The same edit in records.log was refused.
- By reading only, not tested in this round: another order of the fields in a checkpoint line is probably accepted too, for the same reason.
- The rule I wrote for the set was stricter than the product's design. That is not a reason to call the round passed.

## What follows
1. docs/public/VERIFYING.md says "It refuses a changed byte": to be corrected in the repo and on the site.
2. Proposed: refuse a checkpoint line that is not in the exact form the writer makes. First show that every ledger we have, and every older writer version, still verifies. The anchor file stays tolerant (people copy it by hand), and that is documented.
3. The result goes on the results page as a failed bar, next to T1.
4. A fix needs a new set to be measured; L1 cannot be reused.

## Addition, 3:55 AM: second opinion by Sulu (a throwaway ledger, not the sealed set)
Sulu agrees: LOW, the values read are the same and the signature is over the values. Of 18 rewrites of checkpoints.log 6 were accepted: a space before the final newline, spaces after every colon and comma, a tab at the start of a line, reversed field order (so the reading above is now confirmed), a letter of the root as a JSON escape, CRLF line ends. 12 were refused, among them other number forms, upper case, repeated or unknown fields, blank lines and a missing final newline. Not tested: the anchor file, version 3 checkpoints, older writer versions.
