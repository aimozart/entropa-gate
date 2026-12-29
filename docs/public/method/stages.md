# From plan to sealed round

```mermaid
flowchart LR
  P[Plan: goal, bar, forecast] --> R[Failing test] --> B[Smallest change] --> V[Review on a fresh copy]
  V -->|rejected| B
  V --> A[Attack pass] -->|finding, reproduced| R
  A --> S[Sealed round, run once] --> U[Publish, failures included]
```

| Step | What it means | What shows it |
|---|---|---|
| Plan and forecast | The bar, and where possible an expected range, are written before a run. Not every round records when its bar was set. | Forecasts stand next to counts for some rounds. [evidence: docs/public/RESULTS.md] |
| Failing test first | A finding is reproduced as a failing test before anything is changed. | Stated as the rule for findings. [evidence: docs/public/HOW-TO-ATTACK.md] |
| Review on a fresh copy | A second reviewer inside the project re-runs format, lints, tests and guards and reads the difference. It is not an outside audit. | Practice; not checkable from the repository. |
| Attack pass | Only reproduced findings count; a finding is fixed or written into the known limits. | [evidence: docs/public/KNOWN-LIMITS.md] |
| Sealed round | A set written before the run, not used for tuning, run once, then spent. Exceptions are listed per round. | [evidence: docs/public/HOW-TO-ATTACK.md, docs/results/results.json] |
| Publish | Failed bars are published with the counts. | [evidence: docs/public/RESULTS.md] |

The sealed sets were written inside this project. A set written by somebody else would be worth more.
