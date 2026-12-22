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
