# Checks that no workflow runs

Everything else in this folder is run by a workflow or by `scripts/check.sh`. `scripts/tests/checks-are-run.sh` fails when a check is in neither place, or in both.

| Check | What it needs | Who | When |
|---|---|---|---|
| `tools-optional.sh` | cargo on the host, node and minisign | whoever changes such a test | a test that needs an outside program is added or changed |
| `dash1-node-optional.sh` | cargo on the host, node | whoever changes such a test | a dashboard page test is added or changed |
| `s1-package.sh` | Docker, two release builds of the package | the maintainer who releases | before a release |
| `ls3c-image.sh` | Docker, a build of the image | whoever deploys the try service | before each deploy of it |
| `deploy_entropa_scryon.bats` | the program `bats` | whoever deploys with `scripts/deploy-entropa-scryon.sh` | before the next use of that script |
| `rollback_entropa_scryon.bats` | the program `bats` | whoever rolls back with `scripts/rollback-entropa-scryon.sh` | before the next use of that script |
| `migrate_epoch_firestore.bats` | the program `bats` | whoever migrates with `scripts/migrate-epoch-firestore.sh` | before the next use of that script |
| `doc-install1.sh` | a package build, a container engine, minisign, and an install guide | nobody | OUT OF DATE: the guide it follows was never published here, so it cannot pass; to be used again only with a published guide |
| `stub-checker-for-red.sh` | nothing | nobody | not a check: a stand-in that always succeeds, and nothing calls it any more |
