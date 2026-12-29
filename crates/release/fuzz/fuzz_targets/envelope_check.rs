// The oracles over one input, shared by the fuzz target and the replay test (tests/envelope_props.rs):
//  1. as an envelope: accepted only when it holds the one manifest text the key has signed;
//  2. as a change of one byte in the good envelope: refused;
//  3. as the public key given by the reader: only the right key accepts;
//  4. as the text of a manifest that IS signed by the right key: never a panic, and accepted only when it lists exactly the given files,
//     each once, with their true size and hash.
use entropa_release::manifest;

struct Known {
    probe: entropa_core::Probe,
    files: Vec<(String, Vec<u8>)>,
    manifest: String,
    envelope: String,
}
impl Known {
    fn made() -> Known {
        // a made-up key for tests only
        let probe = entropa_core::Probe::from_signing_key_hex(&"2a".repeat(32)).expect("a key");
        let files = vec![
            ("app-1.0.tar.gz".to_string(), b"one".to_vec()),
            ("empty".to_string(), Vec::new()),
        ];
        let manifest = manifest::build("app", "1.0", &files, "{}").expect("built");
        let envelope = manifest::sign(&manifest, &probe).expect("signed");
        Known { probe, files, manifest, envelope }
    }
}

/// Check one input against the oracles; true when it was accepted as an envelope or as a signed manifest.
fn check(k: &Known, data: &[u8]) -> bool {
    let key = k.probe.pubkey_hex();
    let mut accepted = false;
    if let [a, b, x, ..] = data {
        let mut bytes = k.envelope.clone().into_bytes();
        let pos = (usize::from(*a) << 8 | usize::from(*b)) % bytes.len();
        bytes[pos] ^= (*x).max(1);
        if let Ok(changed) = String::from_utf8(bytes) {
            assert!(manifest::verify(&changed, &key, &k.files).is_err(), "byte {pos} changed");
        }
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    if manifest::verify(text, &key, &k.files).is_ok() {
        let v: serde_json::Value = serde_json::from_str(text).expect("JSON");
        assert_eq!(v["manifest"], k.manifest.as_str(), "a text the key never signed");
        accepted = true;
    }
    if manifest::verify(&k.envelope, text, &k.files).is_ok() {
        assert_eq!(text, key, "another key text");
    }
    let envelope = manifest::sign(text, &k.probe).expect("signed");
    if let Ok(v) = manifest::verify(&envelope, &key, &k.files) {
        let m: serde_json::Value = serde_json::from_str(text).expect("JSON");
        let hash = |b: &[u8]| {
            // the manifest of one file, made by the writer, gives its hash
            let one = manifest::build("x", "1", &[("f".to_string(), b.to_vec())], "").expect("built");
            let one: serde_json::Value = serde_json::from_str(&one).expect("JSON");
            one["artifacts"][0]["sha256"].clone()
        };
        let listed = m["artifacts"].as_array().expect("a list");
        assert_eq!((listed.len(), v.artifacts), (k.files.len(), k.files.len()));
        for (name, bytes) in &k.files {
            let of_name: Vec<_> = listed.iter().filter(|a| a["name"] == name.as_str()).collect();
            assert_eq!(of_name.len(), 1, "{name} is listed once");
            assert_eq!(of_name[0]["size"], bytes.len());
            assert_eq!(of_name[0]["sha256"], hash(bytes));
        }
        assert_eq!(m["product"], v.product.as_str());
        assert_eq!(m["version"], v.version.as_str());
        accepted = true;
    }
    accepted
}
