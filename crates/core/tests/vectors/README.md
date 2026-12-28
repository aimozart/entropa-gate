# NIST FIPS-204 test vectors — provenance

> **PUBLIC TEST DATA, TEST ONLY.** Everything in this directory is public: NIST's published ACVP
> known-answer vectors (including their `seed` and `sk` fields, which are public KAT inputs, not
> credentials) and our own `record_v2.json` golden vectors (see `RECORD-V2-README.md`). No private
> key material of ours is committed anywhere in this repository; keys used in tests are generated at
> run time (`Probe::spawn()`) and never written to disk.


> **Not a secret.** `ml_dsa_65_acvp.json`'s hex strings are public NIST ACVP test data, not
> credentials. `scripts/secret-scan.sh` (gitleaks over the tree and full history) reports 0 leaks;
> this directory is allowlisted in `.gitleaks.toml` with that reason.

`ml_dsa_65_acvp.json` contains **official NIST ACVP known-answer test vectors** for
**ML-DSA-65**, extracted **verbatim and unmodified** from NIST's own repository.

| | |
|---|---|
| **Source** | <https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files> |
| **Files** | `ML-DSA-keyGen-FIPS204/internalProjection.json`, `ML-DSA-sigGen-FIPS204/internalProjection.json` |
| **Retrieved** | 2026-08-12 |
| **Parameter set** | ML-DSA-65 (NIST security category 3 — the set Entropa uses) |

## What's committed

A representative subset, so the test suite stays fast:

| Group | Vectors | ACVP group | Exercises |
|---|---|---|---|
| `keyGen` | 12 | tgId 2 | `ML-DSA.KeyGen_internal` — seed ξ → (pk, sk) |
| `sigGenInternalDeterministic` | 8 | tgId 10 | `ML-DSA.Sign_internal` — deterministic (rnd = 0³²) |
| `sigGenExternalPureDeterministic` | 8 | tgId 3 | `ML-DSA.Sign` — full path incl. context string |

## More classes, and a second release

NIST regenerated these sample files: the same `vsId` and group numbers, new values. The subset above is from release
v1.1.0.43 and stays as it is. Two more files were taken from the later release, each case copied unchanged:

| File | Release | Source files | Retrieved |
|---|---|---|---|
| `ml_dsa_65_acvp.json` | v1.1.0.43 (commit `2972def23bf9`) | keyGen, sigGen | 2026-08-12 |
| `ml_dsa_65_acvp_classes.json`, `ml_dsa_65_acvp_v1_1_0_44.json` | v1.1.0.44 (commit `c719d09ba78c`) | keyGen, sigGen, sigVer `internalProjection.json` | 2026-12-27 |

SHA-256 of the full v1.1.0.44 files, first 16 hex digits: keyGen `d4f2771fcb883f8c`, sigGen `ba88872cab864233`, sigVer
`4854f7925098fab1`.

What the tests check, ML-DSA-65 only:

| ACVP class | Checked | Notes |
|---|---|---|
| keyGen | yes | |
| sigGen, external pure, deterministic and with given randomness | yes | the given-randomness form is run through the internal interface with the FIPS 204 framing |
| sigGen, internal, deterministic and with given randomness | yes | |
| sigGen, external mu, deterministic | yes | |
| sigGen, external mu, with given randomness | no | the crate has no public call for it |
| sigVer, external pure, internal, external mu | yes | |
| sigGen and sigVer, preHash (HashML-DSA) | no | the crate has no interface for it |

The product signs and verifies with the external pure form and an empty context. Few of NIST's cases have an empty
context (one of 15 in the sigVer group), and those are the ones that go through the product's own `verify_hex`; a
valid signature with a context must be refused by it. No NIST case goes through the product's signing call. For
signatures made by a cloud key service, one recorded AWS KMS and one recorded Google Cloud KMS signature verify under
`verify_hex` (`crates/kms/tests/`); that is all that is checked about them.

## Running against the *complete* official set

```bash
./fetch.sh          # pulls NIST's full keyGen / sigGen / sigVer files
ENTROPA_ACVP_DIR="$PWD/full" cargo test -p entropa-core --test nist_classes -- --ignored
```

The committed subset is for convenience and CI speed — it is not a curated "vectors we
happen to pass." Every vector in the upstream ML-DSA-65 groups is expected to pass;
`fetch.sh` exists so that claim is independently checkable.

## What this proves (and what it doesn't)

**Proves:** Entropa's post-quantum signing produces byte-for-byte identical output to the
NIST reference for these official vectors — key generation, both signing interfaces, and
signature verification (including rejection of tampered signatures).

**Does not prove:** FIPS certification. Entropa is **not** FIPS-validated and makes no such
claim. Formal validation requires an accredited CMVP/CAVP lab. This is a *correctness*
artifact: built to the standard and demonstrably matching it, not certified against it.
