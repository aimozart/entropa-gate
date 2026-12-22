//! A customer's full export is built without holding the one lock over every partner's tree, so one large download never
//! stalls other partners' submissions and reads. Loopback stand-in only.

use super::export::{export_hook, full_export, ExportQuery};
use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use entropa_core::pqc::Probe;
use std::cell::Cell;
use std::rc::Rc;

const E: &str = "e";

async fn acme_with_three_records(f: &FakeFirestore) -> ProtoState {
    f.put_partner("acme");
    for i in 0..3 {
        f.put_record(E, "acme", i, format!("r{i}").as_bytes(), 100 + i as u64);
    }
    ProtoState::resume(E, Probe::spawn()).await.unwrap()
}

async fn export(s: &ProtoState) -> serde_json::Value {
    let resp = full_export(
        axum::extract::State(s.clone()),
        axum::extract::Query(ExportQuery::default()),
        axum::extract::Extension(crate::dashboard::CustomerSlug("acme".into())),
    )
    .await;
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn the_hook_runs_once_per_exported_record() {
    let f = FakeFirestore::start().await;
    let s = acme_with_three_records(&f).await;
    let calls = Rc::new(Cell::new(0));
    let c = calls.clone();
    export_hook::set(Some(Box::new(move || c.set(c.get() + 1))));
    let out = export(&s).await;
    export_hook::set(None);
    assert_eq!(out["record_count"], 3);
    assert_eq!(calls.get(), 3);
}

#[tokio::test]
async fn ex2_the_export_is_built_with_the_partners_lock_free() {
    let f = FakeFirestore::start().await;
    let s = acme_with_three_records(&f).await;
    let held = Rc::new(Cell::new(0));
    let (h, probe) = (held.clone(), s.clone());
    export_hook::set(Some(Box::new(move || {
        if probe.partners.try_lock().is_err() {
            h.set(h.get() + 1);
        }
    })));
    let out = export(&s).await;
    export_hook::set(None);
    assert_eq!(out["record_count"], 3);
    assert_eq!(
        held.get(),
        0,
        "records were built while every partner's tree stayed locked"
    );
}

#[tokio::test]
async fn ex2b_the_export_still_carries_every_record_and_the_checkpoint() {
    let f = FakeFirestore::start().await;
    let s = acme_with_three_records(&f).await;
    let out = export(&s).await;
    assert_eq!(out["partner"], "acme");
    assert_eq!(out["checkpoint_size"], 3);
    assert!(out["checkpoint_signature"].is_string());
    let records = out["records"].as_array().unwrap();
    assert_eq!(records.len(), 3);
    for (i, r) in records.iter().enumerate() {
        assert_eq!(r["index"], i);
        assert_eq!(r["timestamp"], 100 + i as u64);
        assert_eq!(
            r["hash"],
            hex::encode(entropa_core::merkle::leaf_hash(format!("r{i}").as_bytes()))
        );
    }
}
