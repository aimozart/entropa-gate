//! A cancelled partner's tree stays wiped: a queued message for a partner that is not in the registry, or for one whose tree
//! was just wiped, is acknowledged and dropped (never recreates the tree or stores a record), and a save in flight when the
//! wipe starts finishes first and is wiped with the rest. Loopback stand-in only.

use super::push::handle_push;
use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use base64::Engine;
use entropa_core::pqc::Probe;

const E: &str = "e";

fn queued(partner: &str) -> Vec<u8> {
    let inner = serde_json::json!({"partner": partner, "payload": "x"}).to_string();
    serde_json::json!({
        "message": {"data": base64::engine::general_purpose::STANDARD.encode(inner)}
    })
    .to_string()
    .into_bytes()
}

async fn acme_resumed(f: &FakeFirestore) -> ProtoState {
    f.put_partner("acme");
    f.put_record(E, "acme", 0, b"r0", 100);
    ProtoState::resume(E, Probe::spawn()).await.unwrap()
}

#[tokio::test]
async fn w1_a_queued_message_for_a_partner_not_in_the_registry_is_dropped() {
    let f = FakeFirestore::start().await;
    let s = acme_resumed(&f).await;
    assert_eq!(
        handle_push(&s, &queued("ghost")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        s.len("ghost"),
        0,
        "a tree was made for a partner not in the registry"
    );
    assert_eq!(f.record_count(E, "ghost"), 0, "a record was stored for it");
    assert_eq!(s.dropped_messages("partner_unknown"), 1);
}

#[tokio::test]
async fn w2_a_queued_message_after_the_wipe_never_recreates_the_tree() {
    let f = FakeFirestore::start().await;
    let s = acme_resumed(&f).await;
    assert!(s.delete_partner_tree("acme").await);
    // the registry still lists the partner (its record is deleted after the tree, and caches lag)
    assert_eq!(
        handle_push(&s, &queued("acme")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(s.len("acme"), 0, "the wiped tree was made again");
    assert_eq!(
        f.record_count(E, "acme"),
        0,
        "a record was stored after the wipe"
    );
}

#[tokio::test]
async fn w3_a_save_in_flight_when_the_wipe_starts_is_wiped_with_the_rest() {
    let f = FakeFirestore::start().await;
    let s = acme_resumed(&f).await;
    let (arrived, release) = f.hold_writes();
    let s1 = s.clone();
    let save = tokio::spawn(async move { s1.ingest("acme", b"late").await });
    arrived.notified().await;
    let s2 = s.clone();
    let wipe = tokio::spawn(async move { s2.delete_partner_tree("acme").await });
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    release.notify_one();
    // how the save ends does not matter here (it may be refused or fail): only what is stored afterwards
    let _ = save.await;
    assert!(wipe.await.unwrap());
    assert_eq!(f.record_count(E, "acme"), 0, "a record survived the wipe");
    assert_eq!(s.len("acme"), 0, "the tree survived the wipe");
}
