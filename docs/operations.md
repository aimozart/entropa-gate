# Operations

The checks that run on the code, and the practice for any action against a running service. Parts written for an earlier
hosted service are marked **outdated**.

## CI and code checks (`scripts/ci.sh`)

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- a secret scan (`scripts/security/secret-scan.sh`)
- a dependency audit (`scripts/security/dependency-audit.sh`)

The workflows in `.github/workflows` run the project's checks on pull requests; `scripts/check.sh` is what they call.

## Checks of a running service (outdated)

`scripts/verify-entropa-persistence.sh` (also reachable as `scripts/smoke.sh`) makes read-only requests to a hosted service of
an earlier design: health, the head, and the full record list, which it then verified offline. The data model it checks was
removed from the library in version 0.2.0 (see the CHANGELOG), and the offline verification step no longer exists here. It is
not a check of the current ledger or gate.

## Observability

- `monitoring/` holds exported alert policies of that earlier service: server errors, a missed heartbeat, failed AI
  decisions, a detected rollback and high memory use. **Outdated** for the current parts: there is no monitoring of the gate's
  decisions among them. For a node directory use `scripts/node-monitor.sh` (read-only, run by your own scheduler) and
  `docs/RUNBOOK-FAILURES.md`.
- Decisions about architecture, safety and product are recorded with the command that shows the outcome, not only the plan.

## Live-testing evidence practice (standing rule)

Any deliberate action against a running service (a resilience test, a forced restart, a corruption test, anything beyond a
read-only check) captures the service's own output for the whole action, not only its status before and after.

- Capture the application's own standard output and error. A request log alone shows method, status and time, not what the
  application said.
- If logs cannot be streamed, poll them at a short interval into a file, without duplicate entries, for as long as the action
  lasts.
- Every action gets its own record, filled in as it happens: the proof expected (which messages or behaviour should appear),
  the outcome observed, and the evidence (the real excerpts).
