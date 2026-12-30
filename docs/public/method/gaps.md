# What is missing

| Gap | Evidence |
|---|---|
| No outside audit or independent review. The review described here is inside the project. | [evidence: docs/public/KNOWN-LIMITS.md, SECURITY.md] |
| No live monitoring by us. For a node directory there is a monitor script the operator runs and a failure runbook; the script does not verify `evidence-ledger`, `council-ledger` or `approvals`. The alert policies in the repository are for an earlier hosted service. | [evidence: scripts/node-monitor.sh, docs/RUNBOOK-FAILURES.md, monitoring] |
| No signed release: the release keys do not exist yet. | [evidence: docs/public/THREAT-MODEL.md, docs/RELEASING.md] |
| Reproducible builds were compared on two machines once, for one commit and one distribution. | [evidence: docs/REPRODUCIBILITY.md] |
| Several measured bars failed and are not yet met. | [evidence: docs/public/RESULTS.md] |
| The sealed sets were written inside the project. | [evidence: docs/public/HOW-TO-ATTACK.md] |
