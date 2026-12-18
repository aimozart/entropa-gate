//! Approval events v2: a request names the node it is for, inside its derived request id; checked against vectors
//! made by an independent generator (docs/evidence/a6-gen-vectors.py).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_approvals::*;
use entropa_core::{CheckpointSigner, Probe};
use serde_json::{Map, Value};

const VECTORS: &str = include_str!("vectors/approval_v2.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

/// The vector's canonical event, signed over its digest by a fresh key, as a record payload.
fn payload(canonical: &str, digest_hex: &str) -> String {
    let mut m: Map<String, Value> = serde_json::from_str(canonical).unwrap();
    let digest: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    m.insert(
        "sig".into(),
        Value::String(Probe::spawn().try_sign_hex(&digest).unwrap()),
    );
    serde_json::to_string(&m).unwrap()
}

/// The request case's canonical object with one field changed.
fn request_with(field: &str, value: Value) -> String {
    let v = vectors();
    let case = &v["cases"][0];
    let mut m: Map<String, Value> =
        serde_json::from_str(case["canonical"].as_str().unwrap()).unwrap();
    match value {
        Value::Null => {
            m.remove(field);
        }
        other => {
            m.insert(field.into(), other);
        }
    }
    let c = serde_json::to_string(&m).unwrap();
    payload(&c, case["digest_hex"].as_str().unwrap())
}

#[test]
fn v2_the_node_id_and_the_request_id_match_the_independent_generator() {
    let v = vectors();
    let key = hex::decode(v["node_key_hex"].as_str().unwrap()).unwrap();
    let mut h = blake3::Hasher::new();
    h.update(b"entropa-approval-node-v1\0");
    h.update(&key);
    let node = hex::encode(h.finalize().as_bytes());
    assert_eq!(node, v["node"].as_str().unwrap());
    let p = &v["cases"][0]["params"];
    let mut h = blake3::Hasher::new();
    h.update(b"entropa-approval-request-id-v2\0");
    for (i, part) in [
        p["actor"].as_str().unwrap().to_string(),
        "delete".to_string(),
        p["subject_hash"].as_str().unwrap().to_string(),
        p["ts"].as_u64().unwrap().to_string(),
        node,
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            h.update(b"\0");
        }
        h.update(part.as_bytes());
    }
    assert_eq!(
        hex::encode(h.finalize().as_bytes()),
        v["request_id"].as_str().unwrap()
    );
}

#[test]
fn v2_every_vector_decodes_and_its_canonical_bytes_and_digest_are_the_generators() {
    let v = vectors();
    for case in v["cases"].as_array().unwrap() {
        let canonical = case["canonical"].as_str().unwrap();
        let digest = case["digest_hex"].as_str().unwrap();
        let kind = case["kind"].as_str().unwrap();
        let se = decode(&payload(canonical, digest)).unwrap_or_else(|e| panic!("{kind}: {e:?}"));
        assert_eq!(
            String::from_utf8(canonical_bytes(&se.event)).unwrap(),
            canonical,
            "{kind}"
        );
        assert_eq!(hex::encode(signing_digest(&se.event)), digest, "{kind}");
        assert_eq!(
            se.event.request_id,
            v["request_id"].as_str().unwrap(),
            "{kind}"
        );
        // and it encodes back to the same payload
        assert_eq!(decode(&encode(&se).unwrap()).unwrap(), se, "{kind}");
    }
}

#[test]
fn v2_a_request_with_a_malformed_or_missing_node_or_an_underived_id_is_refused() {
    let v = vectors();
    let node = v["node"].as_str().unwrap();
    // first the request as it is, so a refusal below is the change's doing
    assert!(
        decode(&request_with("v", Value::from(2))).is_ok(),
        "the v2 request itself must decode"
    );
    for (what, field, value) in [
        (
            "an uppercase node",
            "node",
            Value::from(node.to_uppercase()),
        ),
        ("a 63-character node", "node", Value::from(&node[..63])),
        (
            "a 65-character node",
            "node",
            Value::from(format!("{node}0")),
        ),
        ("a node that is not text", "node", Value::from(7)),
        ("no node", "node", Value::Null),
        (
            "a request id not derived from its fields and node",
            "request_id",
            Value::from("0".repeat(64)),
        ),
        ("a version 3", "v", Value::from(3)),
    ] {
        assert!(
            decode(&request_with(field, value)).is_err(),
            "{what} was accepted"
        );
    }
}

#[test]
fn v2_a_version_1_request_that_names_a_node_is_refused() {
    let v = vectors();
    let mut m: Map<String, Value> =
        serde_json::from_str(v["cases"][0]["canonical"].as_str().unwrap()).unwrap();
    m.insert("v".into(), Value::from(1));
    let c = serde_json::to_string(&m).unwrap();
    assert!(decode(&payload(&c, v["cases"][0]["digest_hex"].as_str().unwrap())).is_err());
}
