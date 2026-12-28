//! NIST ACVP ML-DSA-65 classes beyond `nist_kat.rs`: signature verification (accept and refuse), and signing with
//! supplied randomness and with a supplied mu. The committed cases are copied unchanged from NIST's files; the ignored
//! test runs every case of the full files. HashML-DSA (preHash) is not tested: the crate has no interface for it.
//! Provenance and the table of classes: `tests/vectors/README.md`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// ACVP gives signing keys in the expanded form, which only the deprecated `from_expanded` reads.
#![allow(deprecated)]

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair,
    MlDsa65, Signature, SigningKey, VerifyingKey, B32,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// An ACVP test group of this parameter set, by the fields that tell the classes apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    ExternalPure,
    ExternalPreHash,
    Internal,
    ExternalMu,
}

fn class(group: &Value) -> Class {
    match (
        group["signatureInterface"].as_str().unwrap(),
        group["preHash"].as_str().unwrap(),
        group["externalMu"].as_bool().unwrap(),
    ) {
        ("external", "pure", false) => Class::ExternalPure,
        ("external", "preHash", false) => Class::ExternalPreHash,
        ("internal", "none", false) => Class::Internal,
        ("internal", "none", true) => Class::ExternalMu,
        other => panic!("unknown ACVP group {other:?}"),
    }
}

fn bytes(case: &Value, key: &str) -> Vec<u8> {
    hex::decode(case[key].as_str().unwrap()).unwrap()
}

fn verifying_key(case: &Value) -> VerifyingKey<MlDsa65> {
    let pk = bytes(case, "pk");
    VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(&pk[..]).unwrap())
}

/// `None` when the signature does not decode, which is a refusal.
fn signature(case: &Value) -> Option<Signature<MlDsa65>> {
    let sig = bytes(case, "signature");
    let enc = EncodedSignature::<MlDsa65>::try_from(&sig[..]).ok()?;
    Signature::<MlDsa65>::decode(&enc)
}

/// The 64-byte message representative mu.
fn mu(case: &Value) -> [u8; 64] {
    bytes(case, "mu").try_into().unwrap()
}

/// The ML-DSA-65 cases of one file, each with its class and whether signing was deterministic.
fn cases(file: &Value) -> Vec<(Class, bool, Value)> {
    let mut out = Vec::new();
    for g in file["testGroups"].as_array().unwrap() {
        if g["parameterSet"] == "ML-DSA-65" {
            let det = g["deterministic"].as_bool().unwrap_or(false);
            for t in g["tests"].as_array().unwrap() {
                out.push((class(g), det, t.clone()));
            }
        }
    }
    out
}

/// Check every verification case; returns (class, reason) -> how many.
fn check_sig_ver(file: &Value) -> BTreeMap<(Class, String), usize> {
    let mut seen = BTreeMap::new();
    for (class, _, c) in cases(file) {
        if class == Class::ExternalPreHash {
            continue;
        }
        let want = c["testPassed"].as_bool().unwrap();
        let vk = verifying_key(&c);
        let got = signature(&c).is_some_and(|sig| match class {
            Class::ExternalPure => {
                vk.verify_with_context(&bytes(&c, "message"), &bytes(&c, "context"), &sig)
            }
            Class::Internal => vk.verify_internal(&bytes(&c, "message"), &sig),
            Class::ExternalMu => vk.verify_mu(&mu(&c).into(), &sig),
            Class::ExternalPreHash => unreachable!(),
        });
        assert_eq!(got, want, "sigVer tcId {}: {}", c["tcId"], c["reason"]);
        // the function the product verifies with: external, pure, empty context
        if class == Class::ExternalPure {
            let product = entropa_core::verify_hex(
                c["pk"].as_str().unwrap(),
                &bytes(&c, "message"),
                c["signature"].as_str().unwrap(),
            );
            let empty = c["context"].as_str().unwrap().is_empty();
            assert_eq!(product, want && empty, "verify_hex, tcId {}", c["tcId"]);
        }
        *seen
            .entry((class, c["reason"].as_str().unwrap().to_string()))
            .or_insert(0) += 1;
    }
    seen
}

/// Check every signing case that has a public interface; returns (class, deterministic) -> how many.
fn check_sig_gen(file: &Value) -> BTreeMap<(Class, bool), usize> {
    let mut seen = BTreeMap::new();
    for (class, det, c) in cases(file) {
        // preHash has no interface; mu with supplied randomness is not public in the crate
        if class == Class::ExternalPreHash || (class == Class::ExternalMu && !det) {
            continue;
        }
        let sk = bytes(&c, "sk");
        let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(
            &ExpandedSigningKeyBytes::<MlDsa65>::try_from(&sk[..]).unwrap(),
        );
        let rnd = if det {
            B32::default()
        } else {
            B32::try_from(&bytes(&c, "rnd")[..]).unwrap()
        };
        let sig = match class {
            Class::ExternalPure if det => sk
                .sign_deterministic(&bytes(&c, "message"), &bytes(&c, "context"))
                .unwrap(),
            // no public call takes the randomness of the external form: frame the message as FIPS 204
            // Algorithm 2 does (0, context length, context, message) and use the internal one
            Class::ExternalPure => {
                let context = bytes(&c, "context");
                let head = [0u8, u8::try_from(context.len()).unwrap()];
                sk.sign_internal(&[&head, &context, &bytes(&c, "message")], &rnd)
            }
            Class::Internal => sk.sign_internal(&[&bytes(&c, "message")], &rnd),
            Class::ExternalMu => sk.sign_mu_deterministic(&mu(&c).into()),
            Class::ExternalPreHash => unreachable!(),
        };
        assert_eq!(
            hex::encode(sig.encode()),
            c["signature"].as_str().unwrap().to_lowercase(),
            "sigGen tcId {}",
            c["tcId"]
        );
        *seen.entry((class, det)).or_insert(0) += 1;
    }
    seen
}

fn committed() -> Value {
    serde_json::from_str(include_str!("vectors/ml_dsa_65_acvp_classes.json")).unwrap()
}

#[test]
fn nc1_verification_accepts_and_refuses_as_nist_says() {
    let seen = check_sig_ver(&committed()["sigVer"]);
    let classes: BTreeSet<Class> = seen.keys().map(|(c, _)| *c).collect();
    assert_eq!(
        classes,
        BTreeSet::from([Class::ExternalPure, Class::Internal, Class::ExternalMu])
    );
    // one accepting case and four ways of being wrong in each class
    assert_eq!(seen.len(), 15, "{seen:?}");
}

#[test]
fn nc2_a_nist_signature_with_an_empty_context_is_judged_by_verify_hex_itself() {
    let empty = cases(&committed()["sigVer"])
        .into_iter()
        .filter(|(class, _, c)| *class == Class::ExternalPure && c["context"] == "")
        .count();
    assert_eq!(empty, 1);
}

#[test]
fn nc3_signing_with_supplied_randomness_and_mu_gives_nists_bytes() {
    let seen = check_sig_gen(&committed()["sigGen"]);
    assert_eq!(
        seen,
        BTreeMap::from([
            ((Class::ExternalPure, false), 3),
            ((Class::Internal, false), 3),
            ((Class::ExternalMu, true), 3),
        ])
    );
}

/// Every ML-DSA-65 case of NIST's full files. `ENTROPA_ACVP_DIR` names the directory `tests/vectors/fetch.sh` writes.
#[test]
#[ignore = "needs NIST's full files: set ENTROPA_ACVP_DIR"]
fn nc4_every_case_of_the_full_files() {
    let dir =
        std::path::PathBuf::from(std::env::var_os("ENTROPA_ACVP_DIR").expect("the directory"));
    let load = |name: &str| -> Value {
        serde_json::from_slice(&std::fs::read(dir.join(name)).unwrap()).unwrap()
    };
    let ver = check_sig_ver(&load("ML-DSA-sigVer-FIPS204.json"));
    let gen = check_sig_gen(&load("ML-DSA-sigGen-FIPS204.json"));
    println!("sigVer: {} cases", ver.values().sum::<usize>());
    println!("sigGen: {} cases {gen:?}", gen.values().sum::<usize>());
    assert_eq!(ver.values().sum::<usize>(), 45);
    assert_eq!(gen.values().sum::<usize>(), 75);
}

/// Key generation: the seed expands to NIST's public and expanded secret key. Returns how many cases were checked.
fn check_key_gen(file: &Value) -> usize {
    let mut n = 0;
    for g in file["testGroups"].as_array().unwrap() {
        if g["parameterSet"] != "ML-DSA-65" {
            continue;
        }
        for c in g["tests"].as_array().unwrap() {
            let seed = B32::try_from(&bytes(c, "seed")[..]).unwrap();
            let sk = SigningKey::<MlDsa65>::from_seed(&seed);
            assert_eq!(
                hex::encode(sk.verifying_key().encode()),
                c["pk"].as_str().unwrap().to_lowercase(),
                "keyGen tcId {}",
                c["tcId"]
            );
            assert_eq!(
                hex::encode(sk.expanded_key().to_expanded()),
                c["sk"].as_str().unwrap().to_lowercase(),
                "keyGen tcId {}",
                c["tcId"]
            );
            n += 1;
        }
    }
    n
}

/// The same classes as `nist_kat.rs`, from NIST's later release of the sample vectors.
#[test]
fn nc5_key_generation_and_deterministic_signing_of_the_later_release() {
    let file: Value =
        serde_json::from_str(include_str!("vectors/ml_dsa_65_acvp_v1_1_0_44.json")).unwrap();
    assert_eq!(check_key_gen(&file["keyGen"]), 12);
    assert_eq!(
        check_sig_gen(&file["sigGen"]),
        BTreeMap::from([
            ((Class::ExternalPure, true), 8),
            ((Class::Internal, true), 8)
        ])
    );
}

#[test]
#[ignore = "needs NIST's full files: set ENTROPA_ACVP_DIR"]
fn nc6_every_key_generation_case_of_the_full_file() {
    let dir =
        std::path::PathBuf::from(std::env::var_os("ENTROPA_ACVP_DIR").expect("the directory"));
    let text = std::fs::read(dir.join("ML-DSA-keyGen-FIPS204.json")).unwrap();
    assert_eq!(check_key_gen(&serde_json::from_slice(&text).unwrap()), 25);
}
