//! The internal live explorer -- full record browsing plus a real date-range filter,
//! backed directly by the already-public `/api/chain` read endpoint (no new GCP
//! resources, no duplicated data path). What's actually private here is the page
//! itself: gated behind the same admin session as the rest of `admin/`, so it never
//! becomes a public product surface, even though the underlying read data it
//! displays was already public before this page existed. Record text reaches the page
//! only as text (the page builds its rows with DOM calls), and the page carries a
//! Content-Security-Policy that allows only its own script, by hash.

use crate::html::{page, PagePolicy};
use axum::http::StatusCode;
use std::sync::OnceLock;

const PAGE: &str = include_str!("internal_explorer.html");

/// `'self'` plus the API origin the page's script calls (its `const API = "https://host"` line); `'self'` alone if
/// that line is missing or is not a bare https origin.
fn connect_sources() -> &'static str {
    static C: OnceLock<String> = OnceLock::new();
    C.get_or_init(|| {
        let origin = PAGE
            .split_once("const API = \"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(o, _)| o)
            .and_then(|o| o.strip_prefix("https://").map(|host| (o, host)))
            .filter(|(_, host)| {
                !host.is_empty()
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            });
        match origin {
            Some((o, _)) => format!("'self' {o}"),
            None => "'self'".to_string(),
        }
    })
}

pub(crate) async fn internal_explorer_page() -> axum::response::Response {
    let policy = PagePolicy {
        script: "",
        // the page's own style block and a few style attributes; styles cannot run script
        style: "'unsafe-inline'",
        img: "'self'",
        connect: connect_sources(),
    };
    page(StatusCode::OK, PAGE.to_string(), &policy)
}
