//! What the managed-key clients read from outside: the SPKI wrapper of a public key, Google Cloud KMS's public-key and
//! sign responses, and the key resource name from the environment. None panics; an accepted key or signature has its
//! exact length (and the SPKI one is the bytes after the fixed prefix); an accepted resource name has the full ten-part
//! shape and only letters, digits, '-', '_' and '/', so the URL built from it cannot leave its path.
#![no_main]
use base64::Engine;
use entropa_kms::gcp::{parse_public_key_response, parse_sign_response, sign_request_body, GcpKmsConfig};
use entropa_kms::{raw_key_from_spki, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES, ML_DSA_65_SPKI_PREFIX};
use libfuzzer_sys::fuzz_target;

fn b64(s: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else { return };
    let text = String::from_utf8_lossy(body);
    match mode % 5 {
        0 => {
            // the SPKI bytes; a short input is padded to a full-length key behind the fixed prefix half the time
            let der: Vec<u8> = if body.first().is_some_and(|b| b % 2 == 0) {
                let mut d = ML_DSA_65_SPKI_PREFIX.to_vec();
                d.extend(body.iter().cycle().take(ML_DSA_65_PUBLIC_KEY_BYTES));
                d
            } else {
                body.to_vec()
            };
            let ok = der.len() == ML_DSA_65_SPKI_PREFIX.len() + ML_DSA_65_PUBLIC_KEY_BYTES
                && der.starts_with(&ML_DSA_65_SPKI_PREFIX);
            match raw_key_from_spki(&der) {
                Ok(raw) => {
                    assert!(ok);
                    assert_eq!(raw, der[ML_DSA_65_SPKI_PREFIX.len()..]);
                }
                Err(_) => assert!(!ok),
            }
        }
        1 => {
            if let Ok(k) = parse_public_key_response(&text) {
                assert_eq!(k.len(), ML_DSA_65_PUBLIC_KEY_BYTES);
            }
            // the same bytes as the key inside a well-formed response
            let mut key: Vec<u8> = body.iter().cycle().take(ML_DSA_65_PUBLIC_KEY_BYTES).copied().collect();
            if body.is_empty() {
                key.clear();
            }
            let r = format!("{{\"publicKey\":{{\"data\":\"{}\"}}}}", b64(&key));
            match parse_public_key_response(&r) {
                Ok(k) => assert_eq!(k, key),
                Err(_) => assert_ne!(key.len(), ML_DSA_65_PUBLIC_KEY_BYTES),
            }
        }
        2 => {
            if let Ok(s) = parse_sign_response(&text) {
                assert_eq!(s.len(), ML_DSA_65_SIGNATURE_BYTES);
            }
        }
        3 => {
            let r = GcpKmsConfig::from_vars(|k| (k == "ENTROPA_GCP_KMS_KEY").then(|| text.to_string()));
            if let Ok(c) = r {
                assert_eq!(c.key_version, text.trim());
                assert_eq!(c.key_version.split('/').count(), 10);
                assert!(c.key_version.starts_with("projects/"));
                assert!(c
                    .key_version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/')));
                assert!(!c.key_version.contains("//"));
            }
        }
        _ => {
            // the request body is JSON whose data decodes back to the message
            let v: serde_json::Value = serde_json::from_str(&sign_request_body(body)).unwrap();
            let back = base64::engine::general_purpose::STANDARD
                .decode(v["data"].as_str().unwrap())
                .unwrap();
            assert_eq!(back, body);
        }
    }
});
