//! Model-based property test of submission ingest: seeded random sequences of queued messages (each with a Pub/Sub
//! message id), redeliveries of earlier messages, direct submissions without an id, restarts (a new instance resumed
//! from storage), submissions to a second instance whose copy of the tree is behind, and saves that fail. The model
//! counts the distinct message ids stored and the id-less submissions accepted; after every step storage holds exactly
//! that many records, at indices 0 to n-1 with none missing. STATE_CASES sets the number of sequences (default 64; CI
//! sets fewer); a failure names its seed and steps. Loopback stand-in for Firestore only.

use super::push::handle_push;
use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use base64::Engine;
use entropa_core::pqc::Probe;
use std::collections::HashSet;

const E: &str = "e";

fn key() -> Probe {
    Probe::from_signing_key_hex(&"22".repeat(32)).unwrap()
}

fn pushed(message_id: &str, payload: &str) -> Vec<u8> {
    let inner = serde_json::json!({"partner": "acme", "payload": payload}).to_string();
    serde_json::json!({
        "message": {
            "data": base64::engine::general_purpose::STANDARD.encode(inner),
            "messageId": message_id,
        }
    })
    .to_string()
    .into_bytes()
}

/// xorshift64*: a small seeded generator, so each sequence can be run again from its seed.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
    }
}

fn cases() -> u64 {
    std::env::var("STATE_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64)
}

async fn run(seed: u64) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let f = FakeFirestore::start().await;
    f.put_partner("acme");
    let mut a = ProtoState::resume(E, key()).await.unwrap();
    let b = ProtoState::resume(E, key()).await.unwrap();
    // model: message ids issued so far, those stored, id-less submissions accepted
    let (mut issued, mut stored, mut idless) = (0u64, HashSet::new(), 0usize);
    let mut steps: Vec<String> = Vec::new();
    for _ in 0..16 {
        let to_b = rng.below(4) == 0;
        let s = if to_b { &b } else { &a };
        let on = if to_b { "B" } else { "A" };
        match rng.below(6) {
            0 | 1 => {
                let id = issued;
                issued += 1;
                let ok = handle_push(s, &pushed(&format!("m-{id}"), &format!("p{id}"))).await
                    == axum::http::StatusCode::OK;
                steps.push(format!("{on} push m-{id} -> {ok}"));
                assert!(
                    ok,
                    "seed {seed}: a fresh message was refused; steps {steps:?}"
                );
                stored.insert(id);
            }
            2 => {
                if issued == 0 {
                    continue;
                }
                let id = rng.below(issued);
                let ok = handle_push(s, &pushed(&format!("m-{id}"), &format!("p{id}"))).await
                    == axum::http::StatusCode::OK;
                steps.push(format!("{on} redeliver m-{id} -> {ok}"));
                assert!(ok, "seed {seed}: a redelivery was refused; steps {steps:?}");
                stored.insert(id);
            }
            3 => {
                let n = idless;
                let r = s
                    .ingest("acme", format!("direct-{seed}-{n}").as_bytes())
                    .await;
                steps.push(format!("{on} direct -> {r:?}"));
                assert!(
                    r.is_ok(),
                    "seed {seed}: a direct submission was refused; steps {steps:?}"
                );
                idless += 1;
            }
            4 => {
                a = ProtoState::resume(E, key()).await.unwrap();
                steps.push("restart A".into());
            }
            _ => {
                // the next three record writes fail: an instance whose copy is current fails all its attempts and
                // answers 500 (the message may come again later); one that is behind finds its index taken on the first,
                // reloads and may succeed with the attempts left. Either way 200 means stored and anything else not.
                f.db.lock().unwrap().fail_record_writes = 3;
                let id = issued;
                issued += 1;
                let code = handle_push(s, &pushed(&format!("m-{id}"), &format!("p{id}"))).await;
                f.db.lock().unwrap().fail_record_writes = 0;
                steps.push(format!("{on} push m-{id} with failing writes -> {code}"));
                if code == axum::http::StatusCode::OK {
                    stored.insert(id);
                }
            }
        }
        let want = stored.len() + idless;
        assert_eq!(
            f.record_count(E, "acme"),
            want,
            "seed {seed}: stored records differ from the model; steps {steps:?}"
        );
        for i in 0..want {
            assert!(
                f.record(E, "acme", i).is_some(),
                "seed {seed}: index {i} is missing; steps {steps:?}"
            );
        }
    }
}

#[tokio::test]
async fn q5_ingest_matches_its_model() {
    for seed in 0..cases() {
        run(seed).await;
    }
}
