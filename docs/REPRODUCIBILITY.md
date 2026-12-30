# Reproducibility report: the entropa-gate package (one host 2026-11-17/18; a second machine 2026-12-29)

**Claim made:** the Linux package of the client app (`entropa-gate-0.2.0-linux-x86_64.tar.gz`) is built from a committed source tree with `--locked --offline`, a static glibc link, `SOURCE_DATE_EPOCH`, `--remap-path-prefix` and no debug info, and two builds produce **byte-identical** binaries and a byte-identical tarball.
**Shown once on a second machine:** the two programs in it came out byte-identical, under the conditions of the next section.
**Claim NOT made:** that every machine gives the same bytes. The table under "What was measured" is from ONE host.

## A second machine (2026-12-29)
The program sources of commit `45bc131ffcf599151a949b7f644dcd1f794afa17` (the runner's commit added workflow lines only), built on a GitHub runner and on a machine of ours, both Ubuntu 24.04 on x86_64, with the
flags of `scripts/pkg1-build.sh`:

| program | sha256 on both machines |
|---|---|
| `entropa-gate` | `aedb2b1ffc98dd238b2ddd7625ba3464713b8c05600cbce3bac96d5f1f77b948` |
| `entropa-release` | `557fb62e27f7453eb620860c1073c1da3ae2c687742e5747db7451f6956718e1` |

What had to be equal:
- **The compiler, installed by rustup**, at the version in `rust-toolchain.toml` (1.99.1).
- **Four packages of the system**, because a static program holds parts of the C library and of gcc, and gcc compiles its C parts: `libc6-dev` 2.39-0ubuntu8.14, `gcc-13` and
  `libgcc-13-dev` 13.3.0-6ubuntu2~24.04.2, `binutils` 2.42-4ubuntu2.12. With older versions of all four the runner gave other bytes; they were not tried one by one.

What gave other bytes: the same compiler version as Nix lays it out. Its linker wrapper writes a library search path into the program, which moves the
addresses behind it. What made no difference: the path of the source, and the user's home directory.

Not shown: another distribution, another processor, a second commit, a real release. The tarball was not compared: each of these runs signed it with a key of its own.

## What was measured
| Check | Result |
|---|---|
| Two builds in different target directories, same source path, same toolchain (rustc 1.99.1) and crate cache | `entropa-gate` sha256 `5d6a980b…a855863` and `entropa-release` sha256 `77d3eab5…a9672` identical |
| Two assemblies of the tarball (sorted names, fixed mtime, owner 0/0, `gzip -n`) | tarball sha256 identical in the two builds (see the PKG1 report for the value of each release) |
| An independent rebuild by the reviewer, in a separate tree, with the same script | the `entropa-gate` sha256 was identical (same host, same toolchain image) |
| A third build from the same source in a DIFFERENT directory WITHOUT `--remap-path-prefix` (S2d) | **different** sha256: paths are embedded, so the remap flag is required (this is the check that shows the comparison can see a difference) |
| The SBOM of the shipped closure (`tools/release/sbom_shipped.py`) | 178 components (the lock lists 415 for every platform; the shipped Linux closure is smaller), 169 registry packages with their lock SHA-256, byte-identical on two runs |

**Re-checked 2026-12-28, main `ed29563d8`, same single host.** The SBOM of the shipped closure now lists 183 components and the one made from the whole lock file 419; each was byte-identical on two runs. Two release builds in different target directories gave identical `entropa-gate` and `entropa-release`, but they were dynamically linked. The static package build was NOT re-checked (it needs docker and a static glibc), so the static results in the table above are those of 2026-11-17/18.

## What is NOT proven
- **A second host, for the table above.** Same machine, same kernel, same toolchain image, same crate cache: it proves repeatability there. For a second machine, only what the section above says.
- **Another toolchain, linker or libc version.** The link is static glibc; a musl build or a different glibc would differ.
- **The crate sources themselves.** They come from the local registry cache; Cargo checks each crate against the checksum in `Cargo.lock`, and the SBOM lists those checksums, but the cache was filled by a download we did not repeat from scratch for this report.
- **That the code is safe.** Reproducible bytes show that a binary corresponds to a source tree; they say nothing about the source's quality (no independent review yet).

## How a third party can check
Needs Linux on x86_64 with rustup, `cc`, `minisign` and `systemd-run`, and 25 GB free (on Ubuntu: `cc` is in the package `build-essential`, `minisign` in the package `minisign`, `systemd-run` comes with systemd; rustup is at https://rustup.rs; you also need git). No release of the Gate has been made yet, so there is no release to compare with;
the commit and the two sums above are something to try it on.
1. Check out the commit, then: `cargo fetch --locked` and `scripts/pkg1-build.sh --no-image DIR`. The second needs no network. It builds twice and signs with a test key it makes.
2. Compare the lines `entropa-gate sha256` and `entropa-release sha256` of `DIR/report.txt` with those of the other machine.
3. If they differ, first compare the line `toolchain` and the versions of the four packages (`dpkg-query -W libc6-dev gcc-13 libgcc-13-dev binutils`; from later
   commits on, the report holds them in the line `linker packages`). Equal versions and other bytes are a finding: please report it.
4. Once a signed release exists, verify its signatures with the public key obtained from a second channel (see INSTALL-THE-GATE); today nothing is signed with a release key.
