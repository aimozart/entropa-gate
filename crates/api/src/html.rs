//! Shared HTML helpers for the server-rendered pages (`/block/:index`).

/// Minimal HTML-escaping for any field that could carry user-submitted content
/// (transactions come in via `POST /api/tx`).
pub(crate) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The record pages' only script: the "close this tab" link, wired here rather than by an inline handler.
pub(crate) const CLOSE_TAB_SCRIPT: &str = "document.getElementById(\"close-tab\").addEventListener(\"click\",function(e){e.preventDefault();window.close();});";

/// What a page may load besides its own inline scripts (which are allowed by hash); anything not named is refused.
pub(crate) struct PagePolicy {
    /// Script sources besides the inline scripts' hashes (`'self'` for a page whose script is a file it serves).
    pub script: &'static str,
    pub style: &'static str,
    pub img: &'static str,
    pub connect: &'static str,
}

/// The text of every inline `<script>` (one without `src`), exactly as a browser hashes it.
fn inline_scripts(html: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("<script") {
        let after = &rest[i..];
        let Some(open_end) = after.find('>') else {
            break;
        };
        let body_start = open_end + 1;
        let Some(len) = after[body_start..].find("</script>") else {
            break;
        };
        if !after[..open_end].contains("src=") {
            out.push(&after[body_start..body_start + len]);
        }
        rest = &after[body_start + len..];
    }
    out
}

/// The Content-Security-Policy for `html`: nothing by default; scripts only by the hash of each inline script (plus
/// `policy.script`); no plugins, no `<base>`, no form targets, no framing.
pub(crate) fn csp(html: &str, policy: &PagePolicy) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let mut script: Vec<String> = Vec::new();
    if !policy.script.is_empty() {
        script.push(policy.script.to_string());
    }
    for body in inline_scripts(html) {
        let h = Sha256::digest(body.as_bytes());
        script.push(format!(
            "'sha256-{}'",
            base64::engine::general_purpose::STANDARD.encode(h)
        ));
    }
    let script = if script.is_empty() {
        "'none'".to_string()
    } else {
        script.join(" ")
    };
    format!(
        "default-src 'none'; script-src {script}; style-src {}; img-src {}; connect-src {}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
        policy.style, policy.img, policy.connect
    )
}

/// An HTML response carrying its Content-Security-Policy.
pub(crate) fn page(
    status: axum::http::StatusCode,
    html: String,
    policy: &PagePolicy,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let csp = csp(&html, policy);
    (
        status,
        [(axum::http::header::CONTENT_SECURITY_POLICY, csp)],
        axum::response::Html(html),
    )
        .into_response()
}

/// The record pages: their own inline style, the favicon host, no network calls.
pub(crate) const BLOCK_PAGE_POLICY: PagePolicy = PagePolicy {
    script: "",
    style: "'unsafe-inline'",
    img: "https://scryon.entropa.space",
    connect: "'none'",
};

pub(crate) const BLOCK_PAGE_HEAD: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Entropa — block detail</title>
<link rel="icon" href="https://scryon.entropa.space/assets/favicon.ico">
<style>
:root{color-scheme:dark}
body{margin:0;background:#0a0e14;color:#dbe4f0;font:15px/1.5 -apple-system,system-ui,sans-serif}
.wrap{max-width:760px;margin:0 auto;padding:32px 24px 64px}
.back{color:#7fb8ff;text-decoration:none;font-size:14px}
.back:hover{text-decoration:underline}
h1{margin:16px 0 20px;font-size:28px}
h2{margin:32px 0 12px;font-size:18px;color:#9fb3cc}
table{width:100%;border-collapse:collapse;background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.08);border-radius:10px;overflow:hidden}
.fields th,.fields td{padding:10px 14px;text-align:left;border-top:1px solid rgba(255,255,255,.06)}
.fields tr:first-child th,.fields tr:first-child td{border-top:none}
.fields th{color:#8ea0b8;font-weight:500;width:160px}
.txs th,.txs td{padding:8px 14px;text-align:left;border-top:1px solid rgba(255,255,255,.06);font-size:13px}
.txs th{color:#8ea0b8;font-weight:500}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;word-break:break-all;color:#a8d8ff}
.nav{margin-top:28px;display:flex;justify-content:space-between;font-size:14px}
.nav a{color:#7fb8ff;text-decoration:none}
.nav a:hover{text-decoration:underline}
.muted{color:#5a6b80}
.sep{display:none}
</style></head>
"#;
