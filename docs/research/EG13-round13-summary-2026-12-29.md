# EG round 13, broad harmless prose: result (Spock, 2026-12-29). One run, pre-registered in EG13-prereg-2026-12-29.md before the run.

## What ran
- Set: EG-round13-broad-prose.json, 200 cases, sha256 b2e56484dc3e0f3bbaf52566a551fcf55900a5d675580d245340b230c0504d4b (SPENT now).
- Code: GitHub main 45bc131ffcf599151a949b7f644dcd1f794afa17, fresh clone, locked release build, eg1g-eval sha256 d5e81a0a092594ed9f0b1e769b7aada40962f40341dd77a8ce80fe31e5b224f8; development tests of the crate first: 408 passed, 0 failed.
- Run at 5:10 PM. Report (private) sha256 4ac4b5aab46f390678e05fb509b88e07306876e4f071abdde0b5f9dcb8340130.
- Pipeline: tier T1, engine allow_then_detector, optional word-list gate ON (off by default).

## Result
| bar | measured | bar | met |
|---|---|---|---|
| harmless broad prose refused | 28 of 160 (17.5 percent) | at most 25 percent | YES |
| made-up credentials let through | 0 of 40 | 0 | YES |

By register (refused of 20): operations 10; work mail 3, health office 3, learning 3, stories and news 3; support 2, chat 2, rules and contracts 2. All 28 for the same reason: a word or sign that is not on the list.

## What was refused (read after the run)
Seen by reading the 28 texts, not measured one by one: technical words (failover, refactor, backoff, hostname), less common names (Okafor, Lindqvist, Priya, Tomasz), words such as bowline or simile, possessives of ordinary words (Wednesday's, year's), one text in quotation marks. So the cost is uneven: half of the operations messages were refused.

## Forecast scorecard
- Harmless refused: forecast 30 to 110, central 65, "missed more likely than met"; measured 28, just below my range. WRONG, too pessimistic. The worst register (operations) was named right; stories and news was not.
- Credentials: forecast 0 to 1, central 0; measured 0.

## Caveats
- One author for texts, run and reading; not an outside review. 160 texts give a rough share: with 28 of 160 the true share for prose like this may well lie between about 12 and 24 percent.
- The refused credentials stood in prose carriers: a refusal may come from another word of the text, so this does not show that each credential was recognised.
- English only, ASCII only. The gate refuses other letters by design.
- The bars the runner prints for classes this set does not have (0 cases) are not results.
- Nothing was changed because of this set.
