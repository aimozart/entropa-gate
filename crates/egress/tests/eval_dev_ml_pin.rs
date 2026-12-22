//! The open dev set eval_dev_ml is pinned: its files have the sha256 in EG_FROZEN_ML.json and the counts it states. A change to the set
//! must change the pin in the same commit (the generator, examples/gen_eval_dev_ml.rs, writes both).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use sha2::{Digest, Sha256};
use std::path::Path;

#[test]
fn ml1_the_multi_line_dev_set_matches_its_pin() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("eval_dev_ml");
    let frozen: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("EG_FROZEN_ML.json")).unwrap())
            .unwrap();
    let files = frozen["files"].as_object().unwrap();
    assert_eq!(files.len(), 3);
    for (name, want) in files {
        let got = hex::encode(Sha256::digest(std::fs::read(dir.join(name)).unwrap()));
        assert_eq!(&got, want.as_str().unwrap(), "{name}");
    }
    let count = |f: &str| {
        std::fs::read_to_string(dir.join(f))
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .count()
    };
    assert_eq!(
        count("eg_clean_ml.jsonl") as u64,
        frozen["counts"]["clean"].as_u64().unwrap()
    );
    assert_eq!(
        count("eg_secrets_ml.jsonl") as u64,
        frozen["counts"]["secrets"].as_u64().unwrap()
    );
}
