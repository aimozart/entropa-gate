//! A signed release manifest must name each artifact once, and each given file once: `verify` promises that every given
//! file is listed and every listed file given, which a repeated name could otherwise meet by count alone. The manifests
//! here are made by hand (the builder refuses repeats) and signed with a fixed synthetic key. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_release::{manifest, ReleaseError};

fn probe() -> Probe {
    Probe::from_signing_key_hex(&"07".repeat(32)).unwrap()
}
fn file(name: &str, body: &[u8]) -> (String, Vec<u8>) {
    (name.to_string(), body.to_vec())
}
/// a manifest built for `a` and `b`, then with its artifact list replaced by `list` (entries taken from the built text)
fn manifest_listing(list: &[&str]) -> String {
    let built = manifest::build(
        "product",
        "1.0.0",
        &[file("a", b"one"), file("b", b"two")],
        "{}",
    )
    .unwrap();
    let start = built.find("\"artifacts\":[").unwrap() + "\"artifacts\":[".len();
    let end = built[start..].find(']').unwrap() + start;
    let entries: Vec<&str> = built[start..end].split("},").collect();
    let entry = |n: &str| {
        let e = entries
            .iter()
            .find(|e| e.contains(&format!("\"name\":\"{n}\"")))
            .unwrap();
        if e.ends_with('}') {
            e.to_string()
        } else {
            format!("{e}}}")
        }
    };
    let new: Vec<String> = list.iter().map(|n| entry(n)).collect();
    format!("{}{}{}", &built[..start], new.join(","), &built[end..])
}

#[test]
fn d0_the_hand_made_manifest_with_unique_names_verifies() {
    let p = probe();
    let env = manifest::sign(&manifest_listing(&["a", "b"]), &p).unwrap();
    let v = manifest::verify(
        &env,
        &p.pubkey_hex(),
        &[file("a", b"one"), file("b", b"two")],
    )
    .unwrap();
    assert_eq!(v.artifacts, 2);
}

#[test]
fn d1_a_manifest_that_lists_an_artifact_twice_is_refused() {
    let p = probe();
    let env = manifest::sign(&manifest_listing(&["a", "a"]), &p).unwrap();
    // two files given, two entries listed: b is given but not listed, so the files do not match the manifest
    let r = manifest::verify(
        &env,
        &p.pubkey_hex(),
        &[file("a", b"one"), file("b", b"anything")],
    );
    assert!(matches!(r, Err(ReleaseError::Manifest(_))), "{r:?}");
    let r = manifest::verify(
        &env,
        &p.pubkey_hex(),
        &[file("a", b"one"), file("a", b"one")],
    );
    assert!(matches!(r, Err(ReleaseError::Manifest(_))), "{r:?}");
}

#[test]
fn d2_a_file_given_twice_is_refused() {
    let p = probe();
    let env = manifest::sign(&manifest_listing(&["a", "b"]), &p).unwrap();
    let r = manifest::verify(
        &env,
        &p.pubkey_hex(),
        &[file("a", b"one"), file("a", b"other"), file("b", b"two")],
    );
    assert!(matches!(r, Err(ReleaseError::Mismatch(_))), "{r:?}");
    // the same count as the manifest: a given twice and b missing
    let r = manifest::verify(
        &env,
        &p.pubkey_hex(),
        &[file("a", b"one"), file("a", b"one")],
    );
    assert!(matches!(r, Err(ReleaseError::Mismatch(_))), "{r:?}");
}
