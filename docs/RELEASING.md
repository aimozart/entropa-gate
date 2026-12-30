# Releasing the crates

State as of 2026-12-30. Steps marked **[OWNER]** need the owner's crates.io or GitHub account.

## What is on crates.io
| Crate | Version | From | How it was uploaded |
|---|---|---|---|
| `entropa-winsec`, `entropa-core`, `entropa-egress`, `entropa-witness`, `entropa-approvals` | 0.2.0 | this repository | by hand |
| `entropa-node` | 0.1.5 | `entropa-public` | stays with that repository; not released from here |

Earlier versions of `entropa-core` and `entropa-node` came from `entropa-public`: 0.1.0 and 0.1.1 by hand, 0.1.2 to
0.1.5 through Trusted Publishing.

## How a later version is published
The five crates each have a trusted publisher: this repository, workflow file `publish.yml`, environment `release`.
The environment has the owner as required reviewer and takes the branch `main` only. The `publish` workflow has never
been run.

1. A changed crate needs a new version number; a version on crates.io cannot be uploaded again. The five take their
   version from `[workspace.package]` in the root `Cargo.toml`, and those that depend on each other name that version.
   Update `CHANGELOG.md` and run `./scripts/check.sh` (must exit 0).
2. **[OWNER]** Merge to `main`.
3. **[OWNER]** Start the `publish` workflow by hand on `main` and choose one crate; approve the `release` prompt. A crate
   can only be published after the versions it depends on, so go in the order the workflow lists them: winsec, core,
   egress, witness, approvals.
4. Check the crate's page on crates.io and that docs.rs built the documentation.

The workflow needs no stored token: crates.io gives it a short-lived one inside CI.
All six crates are set to require trusted publishing for new versions, so crates.io refuses an upload with a personal token.

## release.yml (starts from a version tag)
`release.yml` runs when a tag like `v0.2.0` is pushed and would publish `entropa-core` and `entropa-kms`
(`scripts/release-publish.sh`). It **cannot publish today**: the environment `release` takes `main` only, and a tag is
not `main`. Until the owner allows such tags there, use `publish.yml`. `entropa-kms` is not on crates.io; before this
workflow could upload it, it would need a first upload and a trusted publisher of its own. The trusted publishers
named above are for `publish.yml`, so `release.yml` would also need one for `entropa-core`.

`DRY_RUN=1 ./scripts/release-publish.sh` packages and verifies core and kms and uploads nothing.

## Notes
- entropa-api is `publish = false` and is never released. clinic-ops stays pinned to entropa-core 0.1.3 until it is
  adapted: 0.2.0 removed the old `chain`, `block` and `beacon` modules and changed the record encoding (see CHANGELOG and
  docs/evidence/s0e-semver-checks-forced.txt).
- `entropa-node` 0.1.2 on crates.io depends on entropa-core `^0.1`, so it keeps resolving to 0.1.x and is unaffected until
  it is rebuilt against 0.2.
- Yanking or deleting a published crate version is a human decision and is never done by the author.
