# Sealed ledger tamper round L2: result (one run, 2026-12-30)

**BINDING BAR MET.** The bar was 0 of the 585 cases expected to be refused are accepted. 0 were accepted. The 18 cases expected to be accepted (3 untouched controls and 15 anchor files with other spacing) were all accepted. Forecast was 0 wrong.

- Code: main 76eb4c61bae1aca5b1a25def944911ac56ca084c, release profile with debug assertions on, as in L1, so it is not bit for bit the shipped build. Set sha256 c89d5e57c011286046e94fe15775b9a20b987349c941b4f989e62c7038a526c3. Report sha256 60630c0507d1e5cacd200c75b5098b5980d8b8ec2594fe063ed416d173745e8b (EG-L2-report.json, counts and case ids only). 603 cases in 31 classes. The set is SPENT.

## What it does not show
- L2 is our own new set, written after round L1 had failed and after the rule for checkpoint lines had been made stricter. It is not an outside test.
- Spacing in an anchor file is accepted by design and was counted so before the run; in L1 it was counted as a failure. Round L1 stays published as failed.
- Sampled places, not every byte; no version 1 checkpoint lines, no version 2 records, one checkpoint form; not an attacker who holds the node key.
