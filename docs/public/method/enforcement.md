# Where enforcement sits

The rule of the project: a limit that matters is enforced by code that refuses, not by an instruction to a model. On doubt the
code refuses.

```mermaid
flowchart LR
  M[Model or agent] -->|request| G{Gate: token, policy, guard}
  G -->|allow| T[Action or model call]
  G -->|refuse| X[Refused]
  G --> L[(Signed record)]
  M -. a path that does not call the gate is not covered .-> T
```

| Limit | Enforced by | How well | Evidence |
|---|---|---|---|
| Who may do what, for how long, within what budget | signed capability tokens | Tested against named attack cases; delegated block tokens are refused. | [evidence: crates/tokens/tests/battery.rs, crates/tokens/tests/c_no_delegation.rs] |
| Actions allowed by policy | a policy engine | Default is to deny. | [evidence: crates/tiers/tests/cedar.rs] |
| A human decides before a sensitive action | signed approvals, replayed from the log | Binds one node; an approval cannot be the requester's own. | [evidence: crates/approvals/tests/flow.rs, crates/gate/tests/approval_node.rs] |
| What may leave toward a model | a deterministic scanner | A heuristic: it missed cases in the published rounds. | [evidence: crates/egress/tests/decide.rs, docs/public/RESULTS.md] |
| Unsafe code, unpinned CI actions and process files stay out | guard scripts run by CI | Checks of the repository, not of a running system. | [evidence: scripts/check.sh, scripts/tests/no-unsafe-outside-winsec.sh, scripts/tests/actions-pinned.sh, .github/workflows/no-process-files.yml] |

**What an instruction alone does not hold.** Instructions planted in retrieved text were followed in some cases of the sealed
retrieval round; marking text as untrusted asks the model to behave and does not force it.
[evidence: docs/public/RESULTS.md, docs/public/THREAT-MODEL.md]

The gate protects only calls that go through it. [evidence: docs/public/ARCHITECTURE.md]
