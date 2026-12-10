//! Paths as keys: a relative path is written with '/' between its parts on every platform, so a scan that keys files by their
//! relative path (an allowlist, an expected file, an allowed name) matches the same file on Windows, which gives '\'.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::paths::{rel_slash, slash_key};
use std::path::Path;

#[test]
fn a_windows_relative_path_becomes_its_slash_form_and_a_unix_one_is_unchanged() {
    assert_eq!(
        slash_key(r"crates\egress\eval_dev\set.json"),
        "crates/egress/eval_dev/set.json"
    );
    assert_eq!(slash_key(r"src\main.rs"), "src/main.rs");
    assert_eq!(slash_key("src/tools.rs"), "src/tools.rs");
    assert_eq!(slash_key(""), "");
}

#[test]
fn a_path_under_its_base_is_keyed_relative_to_it_and_one_outside_is_none() {
    let base = Path::new("/repo/crates/standards");
    assert_eq!(
        rel_slash(&base.join("src").join("tools.rs"), base).as_deref(),
        Some("src/tools.rs")
    );
    assert_eq!(rel_slash(Path::new("/elsewhere/x.rs"), base), None);
}
