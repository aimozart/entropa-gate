//! The server's error classes: a write that fails in the store or for want of a signer answers a fixed 500
//! {"error":"internal"} that never names a path or a key; a request the parser refuses still answers 400 with its text.
//! Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_platinum::serve::router_with;
use entropa_platinum::{init, load_probe_for, Ledger, SharedSigner};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "serve-internal-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    init(&d).unwrap();
    d
}

fn signer(d: &std::path::Path) -> SharedSigner {
    Arc::new(load_probe_for(d, Ledger::Decisions).unwrap().0)
}

const DECISION: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

async fn post(app: &axum::Router, body: &str) -> (StatusCode, String) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/decision")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let s = r.status();
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    (s, String::from_utf8_lossy(&b).to_string())
}

#[cfg(unix)]
#[tokio::test]
async fn si1_a_write_the_store_refuses_is_a_fixed_internal_error() {
    use std::os::unix::fs::PermissionsExt;
    let d = node("si1");
    let app = router_with(
        d.clone(),
        Ok(signer(&d)),
        Err("no key".into()),
        Err("no key".into()),
    );
    let ledger = d.join("ledger");
    std::fs::create_dir_all(&ledger).unwrap();
    std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (s, b) = post(&app, DECISION).await;
    std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    assert_eq!(b, r#"{"error":"internal"}"#);
}

#[tokio::test]
async fn si2_a_write_without_a_loaded_signer_is_a_fixed_internal_error() {
    let d = node("si2");
    let app = router_with(
        d.clone(),
        Err("the key file must belong to the user running the node".into()),
        Err("no key".into()),
        Err("no key".into()),
    );
    let (s, b) = post(&app, DECISION).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    assert_eq!(b, r#"{"error":"internal"}"#);
}

#[tokio::test]
async fn si3_a_request_the_parser_refuses_is_still_400_with_its_text() {
    let d = node("si3");
    let app = router_with(
        d.clone(),
        Ok(signer(&d)),
        Err("no key".into()),
        Err("no key".into()),
    );
    let (s, b) = post(&app, r#"{"label":"nl_query"}"#).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        b.starts_with(r#"{"error":"#) && b != r#"{"error":"internal"}"#,
        "{b}"
    );
}
