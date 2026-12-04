//! The "Try the gate" service keeps the detector engine on every tier: a word outside the vocabulary is not refused there.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_try::{Config, HttpRequest, Service};
use serde_json::Value;

#[test]
fn t1_the_try_service_runs_the_default_engine_on_every_tier() {
    let s = Service::new(
        Probe::from_signing_key_hex(&format!("{:02x}", 11u8).repeat(32)).unwrap(),
        Config::default(),
    );
    for tier in ["T1", "T2", "T3"] {
        for (text, want) in [
            ("please send zqxvbn now", "allow"),
            ("How many claims were denied last month?", "allow"),
        ] {
            let body = serde_json::json!({"text": text, "tier": tier}).to_string();
            let r = s.handle(
                &HttpRequest {
                    content_type: "application/json",
                    client: "client-g",
                    body: body.as_bytes(),
                },
                1_800_000_000,
            );
            assert_eq!(r.status, 200, "{}", r.body);
            let b: Value = serde_json::from_str(&r.body).unwrap();
            assert_eq!(b["decision"], want, "{tier} {text}");
        }
    }
}
