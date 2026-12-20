//! The internal explorer page (admin only): record text written by partners reaches the page only as text, never as
//! markup, and the page carries a strict Content-Security-Policy that allows its own script by hash. Its own binary,
//! because it sets the admin secret in the environment. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod csp_rules;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_api::transparency_proto::{router, ProtoState};
use serde_json::Value;
use tower::ServiceExt;

const SECRET: &str = "synthetic-admin-secret-for-tests";

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "xp-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The page exactly as the service serves it to an admin: (status, CSP header, body).
async fn page() -> (StatusCode, Option<String>, String) {
    std::env::set_var("ENTROPA_ADMIN_SECRET", SECRET);
    let resp = router(ProtoState::with_partner_keys(&[]))
        .oneshot(
            Request::builder()
                .uri("/internal-explorer")
                .header("authorization", format!("Bearer {SECRET}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csp = resp
        .headers()
        .get("content-security-policy")
        .map(|v| v.to_str().unwrap().to_string());
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, csp, String::from_utf8(body.to_vec()).unwrap())
}

/// node runs the page's script; a missing node skips loudly unless ENTROPA_REQUIRE_TOOLS=1.
fn node_or_skip(test: &str) -> bool {
    let present = std::process::Command::new("node")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if present {
        return true;
    }
    assert!(
        std::env::var("ENTROPA_REQUIRE_TOOLS").as_deref() != Ok("1"),
        "{test}: node is required (ENTROPA_REQUIRE_TOOLS=1) but was not found"
    );
    eprintln!("SKIPPED {test}: node is not installed here, so the page's script was not run");
    false
}

#[tokio::test]
async fn xp1_the_explorer_page_has_a_strict_csp_that_allows_its_own_script() {
    let (status, csp, html) = page().await;
    assert_eq!(status, StatusCode::OK, "setup: the admin gets the page");
    assert!(
        !csp_rules::inline_scripts(&html).is_empty(),
        "setup: the page has its script inline"
    );
    csp_rules::check(&html, csp.as_deref(), "/internal-explorer");
}

#[tokio::test]
async fn xp2_hostile_record_text_reaches_the_page_only_as_text() {
    if !node_or_skip("xp2") {
        return;
    }
    let (status, _, html) = page().await;
    assert_eq!(status, StatusCode::OK, "setup: the admin gets the page");
    let d = scratch("xp2");
    std::fs::write(d.join("page.html"), &html).unwrap();
    std::fs::write(d.join("harness.js"), include_str!("explorer_harness.js")).unwrap();
    let o = std::process::Command::new("node")
        .arg(d.join("harness.js"))
        .arg(d.join("page.html"))
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "setup: the harness ran: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let r: Value = serde_json::from_str(out.lines().last().unwrap_or(""))
        .expect("setup: the harness answered");
    let strings = |k: &str| -> Vec<String> {
        r[k].as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
            .collect()
    };
    let html_set = strings("html");
    assert!(
        html_set.is_empty(),
        "text was assigned as HTML: {html_set:?}"
    );
    for (name, value) in r["attrs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a[0].as_str().unwrap(), a[1].as_str().unwrap()))
    {
        assert!(
            !name.to_ascii_lowercase().starts_with("on"),
            "an inline handler attribute {name} was set"
        );
        if name == "href" || name == "src" {
            assert!(
                value.starts_with("https://") || value.starts_with("blob:"),
                "{name} set to {value:?}"
            );
        }
    }
    for p in r["props"].as_array().unwrap() {
        assert_ne!(
            p[1], "string",
            "a handler property {} was set to a string",
            p[0]
        );
    }
    let text = strings("text").join("\u{1}");
    for h in [
        "<svg onload=alert()>",
        "<base href=//x.co>",
        "<img src=x onerror=alert(2)>",
    ] {
        assert!(
            text.contains(h),
            "the record text {h:?} is still shown, as text"
        );
    }
}
