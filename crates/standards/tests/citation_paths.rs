//! A guardrail's file is a path inside the repository: an absolute path or one that climbs out with `..` is refused when the
//! citations file is read, and the subject check never reads a file outside the root, so a marker kept elsewhere cannot satisfy it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_standards::citations::{self, Finding};
use serde_json::Value;
use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn citations_json() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(repo().join("compliance/citations.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn cp1_a_guardrail_file_outside_the_repository_is_refused_when_read() {
    let mut accepted = Vec::new();
    for path in [
        "../outside/guard.rs",
        "/etc/hostname",
        "crates/../../outside/guard.rs",
        "crates/./../../x.rs",
        "C:\\outside\\guard.rs",
    ] {
        let mut v = citations_json();
        v["guardrails"][0]["file"] = Value::String(path.into());
        if citations::parse(&v.to_string()).is_ok() {
            accepted.push(path);
        }
    }
    assert!(accepted.is_empty(), "accepted: {accepted:?}");
}

#[test]
fn cp2_the_subject_check_never_reads_outside_the_root() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    let mut c = citations::parse(&citations_json().to_string()).unwrap();
    let marker = c.guardrails[0].marker.clone();
    std::fs::write(t.path().join("outside.rs"), format!("// {marker}\n")).unwrap();
    c.guardrails[0].file = "../outside.rs".into();
    let f = citations::check_subjects(&c, &root);
    assert!(
        f.iter()
            .any(|x| matches!(x, Finding::MissingSubject { file, .. } if file == "../outside.rs")),
        "a marker outside the root satisfied the check: {f:?}"
    );
}

#[test]
fn cp3_ordinary_repository_paths_are_still_accepted() {
    let mut v = citations_json();
    v["guardrails"][0]["file"] = Value::String("crates/standards/src/citations.rs".into());
    assert!(citations::parse(&v.to_string()).is_ok());
}

#[cfg(unix)]
#[test]
fn cp4_a_symlink_inside_the_root_that_points_outside_does_not_satisfy_the_check() {
    // the attack: a path that looks inside the repository (no root, no ..) but is a link to a file outside it holding the marker
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    let mut c = citations::parse(&citations_json().to_string()).unwrap();
    let marker = c.guardrails[0].marker.clone();
    std::fs::write(t.path().join("outside.rs"), format!("// {marker}\n")).unwrap();
    std::os::unix::fs::symlink(t.path().join("outside.rs"), root.join("link.rs")).unwrap();
    c.guardrails[0].file = "link.rs".into();
    let f = citations::check_subjects(&c, &root);
    assert!(
        f.iter()
            .any(|x| matches!(x, Finding::MissingSubject { file, .. } if file == "link.rs")),
        "a marker outside the root satisfied the check through a link: {f:?}"
    );
}
