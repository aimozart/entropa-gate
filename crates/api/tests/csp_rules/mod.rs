//! The Content-Security-Policy every served HTML page must carry, checked against the page itself.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn directives(csp: &str) -> BTreeMap<String, Vec<String>> {
    csp.split(';')
        .filter_map(|d| {
            let mut it = d.split_whitespace();
            let name = it.next()?.to_ascii_lowercase();
            Some((name, it.map(str::to_string).collect()))
        })
        .collect()
}

/// The text of every inline `<script>` (one without a `src`), exactly as the browser hashes it.
pub fn inline_scripts(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("<script") {
        let after = &rest[i..];
        let open_end = after.find('>').expect("a script tag closes");
        let tag = &after[..open_end];
        let body_start = open_end + 1;
        let close = after[body_start..]
            .find("</script>")
            .expect("a script element ends")
            + body_start;
        if !tag.contains("src=") {
            out.push(after[body_start..close].to_string());
        }
        rest = &after[close..];
    }
    out
}

fn sha256_source(text: &str) -> String {
    let d = Sha256::digest(text.as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(d)
    )
}

/// `csp` is the page's header value (None when missing); `what` names the page in failures.
pub fn check(html: &str, csp: Option<&str>, what: &str) {
    let csp = csp.unwrap_or_else(|| panic!("{what}: no Content-Security-Policy header"));
    let d = directives(csp);
    let none = vec!["'none'".to_string()];
    for name in ["base-uri", "form-action", "frame-ancestors", "object-src"] {
        assert_eq!(
            d.get(name),
            Some(&none),
            "{what}: {name} must be 'none' in {csp}"
        );
    }
    let default = d
        .get("default-src")
        .unwrap_or_else(|| panic!("{what}: no default-src in {csp}"));
    assert!(
        default == &none || default == &vec!["'self'".to_string()],
        "{what}: default-src must be 'none' or 'self' in {csp}"
    );
    let script = d.get("script-src").unwrap_or(default);
    for s in script {
        assert!(
            s == "'self'" || s == "'none'" || s.starts_with("'sha256-") || s.starts_with("'nonce-"),
            "{what}: script-src allows {s} in {csp}"
        );
    }
    if let Some(connect) = d.get("connect-src") {
        for s in connect {
            let named_https =
                s.starts_with("https://") && !s.contains('*') && s.len() > "https://".len();
            assert!(
                s == "'self'" || s == "'none'" || named_https,
                "{what}: connect-src allows {s} in {csp}"
            );
        }
    }
    for body in inline_scripts(html) {
        let h = sha256_source(&body);
        assert!(
            script.contains(&h),
            "{what}: an inline script is not allowed by its hash {h} in {csp}"
        );
    }
}
