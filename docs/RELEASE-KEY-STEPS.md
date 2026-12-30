# The two release keys: steps for the owner

These keys sign the Linux package. Only the owner makes, keeps and uses them, by hand. They are not the key of a node
(`docs/RUNBOOK-KEYS.md`). No real release key exists yet. The commands under Make and Keep were tried with throwaway keys on 2026-12-29, and
`release-rehearsal.sh` as a whole with a throwaway key directory and a password, but only with `--no-image`: its container steps have not been run with a key directory.

| key | signs | protected by |
|---|---|---|
| minisign (Ed25519) | `SHA256SUMS`, checked by a separate program | a password you choose |
| ML-DSA-65 (post-quantum) | `MANIFEST.json`, checked by `entropa-release` | **nothing but the file's mode**: whoever reads the file has the key |

So the medium that holds them must itself be encrypted.

## Make
On a machine you trust, off the network, with `minisign` installed and `entropa-release` built from source
(`cargo build --release --locked --offline -p entropa-release`). `KEYS` is a new directory on the encrypted medium.
```
umask 077
mkdir KEYS && cd KEYS
entropa-release keygen --out entropa-release-mldsa.seed > public-key-and-id.txt
minisign -G -p entropa-release-minisign.pub -s entropa-release-minisign.key
```
minisign asks for the password twice. Neither program overwrites a key that is there. The directory must hold exactly these four names; the
package scripts look for them:
`entropa-release-mldsa.seed` (secret), `entropa-release-minisign.key` (secret), `entropa-release-minisign.pub`, `public-key-and-id.txt`.

## Keep
1. Copy the directory to a second encrypted medium, kept in another place. Keep the password apart from both.
2. Prove the copy, because an unread copy is not a backup. In `KEYS`: `sha256sum * > ../sums`. In the copy: `sha256sum -c` with that file.
   Then sign something with the copy and check it against the public key of the first:
```
mkdir ../trial && echo hello > ../trial/file
minisign -S -s COPY/entropa-release-minisign.key -m ../trial/file
minisign -V -P "$(sed -n 2p KEYS/entropa-release-minisign.pub)" -m ../trial/file
```
3. Never put a secret file, or a photo or print of it, into a repository, a chat, a mail, a cloud folder or a CI secret.

## Publish the public halves
On two channels that one intruder would not hold together (for example the repository and the project's site): the second line of
`entropa-release-minisign.pub`, and the `public key:` line of `public-key-and-id.txt` with its `key id:`. A user compares the two.

## Use
1. Check out the commit to release; `git status` must be clean. Fetch the crates first (`cargo fetch --locked`), then go off the network.
2. `scripts/release-rehearsal.sh --key-dir KEYS --out OUT`. It builds twice, signs, installs, checks with a verifier built from a clean checkout, and
   tries a changed copy. minisign needs the password twice, once for each assembly; the script says so on the terminal, and what you type is not shown.
   It publishes nothing. It needs Docker for the container steps. With `--no-image` it leaves them out and ends with `NOT COMPLETE` (exit 3).
3. Compare the key lines it prints with the published ones. Then take the medium out. Copy four lines of the package's `report.txt` into the release notes: the two
   programs' sha256, `toolchain` and `linker packages`. Without the last two nobody can build the same bytes (`docs/REPRODUCIBILITY.md`).
4. Never publish an older package that does not hold the backup script (`node-backup.sh`) beside a newer one that does: an upgrade or
   rollback between the two is not tested.

## A key is lost (nobody else has it)
Use the second medium, prove it as above, and make a new second copy. If both are gone, make new keys and publish them on both channels, with the date
and the reason. Old packages stay checkable with the old public keys, so keep those published and marked as retired.

## A key may be known to somebody else
**There is no revocation.** The installer accepts whatever verifies under the key the user gives it, for ever.
1. Take down the downloads and say so on both channels at once: the old key's id, and from when it must not be trusted.
2. Make new keys on a clean machine. Never sign the new key with the old one as the only proof: an intruder can do that too.
3. Publish the sha256 of each genuine old package, so that users can tell it from a later forgery. Build and sign the current release again.
4. An install verified under the old key is not changed by any of this. Users must be told to check it against the published sha256.

If only one of the two keys is affected, replace both all the same.
