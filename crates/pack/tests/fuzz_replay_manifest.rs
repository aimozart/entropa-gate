//! F8 replay: the pack manifest fuzz target's oracles (fuzz/fuzz_targets/pack_check.rs) over every seed, as a normal
//! test. Seeds: a valid manifest, and that manifest with paths that escape or name the decoy, links, duplicate and
//! unknown fields, a wire mismatch, shared files, an empty or foreign chain, and size edges.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]
use serde_json::{json, Value};

include!("../fuzz/fuzz_targets/pack_check.rs");

fn manifest() -> Value {
    json!({
        "format": 1,
        "name": "e1-demo",
        "version": "1.0.0",
        "wire": entropa_pack::WIRE_VERSION,
        "hardware": "cpu",
        "program": { "file": "bin/detector", "sha256": sha_hex(PACK_FILES[0].1) },
        "components": [{
            "id": "enc1", "file": "models/enc1.bin", "sha256": sha_hex(PACK_FILES[1].1),
            "license": "Apache-2.0", "attribution": "NOTICES/enc1.txt", "attribution_sha256": sha_hex(PACK_FILES[2].1)
        }],
        "chain": [{ "component": "enc1", "threshold_milli": 990, "unsure": [600, 990] }],
        "matrix": { "set_sha256": "aa".repeat(32), "result_sha256": "bb".repeat(32) }
    })
}

fn with(f: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut v = manifest();
    f(&mut v);
    serde_json::to_vec(&v).unwrap()
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let decoy_sha = sha_hex(DECOY.1);
    let mut s: Vec<(&'static str, Vec<u8>)> = vec![("valid", with(|_| {}))];
    for (name, path) in [
        ("program dot-dot", "../outside.bin"),
        ("program absolute", "/etc/hostname"),
        ("program dot", "./bin/detector"),
        ("program double slash", "bin//detector"),
        ("program backslash", "bin\\detector"),
        ("program trailing slash", "bin/detector/"),
        ("program is a directory", "bin"),
        ("program is the manifest", "manifest.json"),
    ] {
        let p = path.to_string();
        let sha = if path.contains("outside") {
            decoy_sha.clone()
        } else {
            sha_hex(PACK_FILES[0].1)
        };
        s.push((
            name,
            with(move |v| v["program"] = json!({ "file": p, "sha256": sha })),
        ));
    }
    let d = decoy_sha.clone();
    s.push((
        "model dot-dot",
        with(move |v| {
            v["components"][0]["file"] = json!("models/../../outside.bin");
            v["components"][0]["sha256"] = json!(d);
        }),
    ));
    s.push((
        "model is the program",
        with(|v| {
            v["components"][0]["file"] = json!("bin/detector");
            v["components"][0]["sha256"] = json!(sha_hex(PACK_FILES[0].1));
        }),
    ));
    s.push((
        "wire mismatch",
        with(|v| v["wire"] = json!(entropa_pack::WIRE_VERSION + 1)),
    ));
    s.push(("unknown field", with(|v| v["extra"] = json!(1))));
    s.push(("empty chain", with(|v| v["chain"] = json!([]))));
    s.push((
        "foreign chain",
        with(|v| v["chain"][0]["component"] = json!("enc2")),
    ));
    s.push((
        "duplicate component",
        with(|v| {
            let c = v["components"][0].clone();
            v["components"].as_array_mut().unwrap().push(c);
        }),
    ));
    s.push((
        "upper hex",
        with(|v| v["program"]["sha256"] = json!(sha_hex(PACK_FILES[0].1).to_uppercase())),
    ));
    s.push((
        "unsure inverted",
        with(|v| v["chain"][0]["unsure"] = json!([990, 600])),
    ));
    s.push((
        "threshold over 1000",
        with(|v| v["chain"][0]["threshold_milli"] = json!(65535)),
    ));
    let valid = String::from_utf8(with(|_| {})).unwrap();
    s.push((
        "duplicate field",
        valid
            .replacen("\"format\":1,", "\"format\":1,\"format\":1,", 1)
            .into_bytes(),
    ));
    s.push(("not json", b"{".to_vec()));
    s.push(("empty", Vec::new()));
    s.push(("over the cap", vec![b' '; 64 * 1024 + 1]));
    s
}

#[test]
fn fm1_every_seed_meets_the_oracles() {
    let t = tempfile::tempdir().unwrap();
    lay_out(t.path());
    let mut accepted = Vec::new();
    for (name, bytes) in seeds() {
        let ok = entropa_pack::verify(&t.path().join("pack"), "").is_ok();
        assert!(!ok, "verified under an empty key");
        check_pack(t.path(), &bytes);
        if entropa_pack::verify(
            &t.path().join("pack"),
            &entropa_core::Probe::from_signing_key_hex(PACK_SEED)
                .unwrap()
                .pubkey_hex(),
        )
        .is_ok()
        {
            accepted.push(name);
        }
    }
    assert_eq!(accepted, vec!["valid"], "only the valid manifest verifies");
}

#[cfg(unix)]
#[test]
fn fm2_a_link_inside_the_pack_to_the_decoy_meets_the_oracles() {
    let t = tempfile::tempdir().unwrap();
    lay_out(t.path());
    std::os::unix::fs::symlink(
        t.path().join(DECOY.0),
        t.path().join("pack/models/link.bin"),
    )
    .unwrap();
    let d = sha_hex(DECOY.1);
    check_pack(
        t.path(),
        &with(move |v| {
            v["components"][0]["file"] = json!("models/link.bin");
            v["components"][0]["sha256"] = json!(d);
        }),
    );
}
