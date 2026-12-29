# What is missing

| Gap | Evidence |
|---|---|
| No outside audit or independent review. The review described here is inside the project. | [evidence: docs/public/KNOWN-LIMITS.md, SECURITY.md] |
| No monitoring of the gate's decisions and no failure runbook for it. The alert policies in the repository watch service health and errors of a hosted service. | [evidence: monitoring, docs/runbooks] |
| No signed release: the release keys do not exist yet. | [evidence: docs/public/THREAT-MODEL.md, docs/RELEASING.md] |
| Reproducible builds were measured on one machine only. | [evidence: docs/REPRODUCIBILITY.md] |
| Several measured bars failed and are not yet met. | [evidence: docs/public/RESULTS.md] |
| The sealed sets were written inside the project. | [evidence: docs/public/HOW-TO-ATTACK.md] |
