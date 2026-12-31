//! What the commands write into an output directory never goes through a link that is already there, and an export never
//! writes onto the files it reads.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use entropa_gate::config::Config;
#[cfg(unix)]
use entropa_gate::explorer::generate;
#[cfg(unix)]
use entropa_gate::work::{configure, export_work};
#[cfg(unix)]
use entropa_gate::{keys, node};
#[cfg(unix)]
use std::os::unix::fs::symlink;

#[cfg(unix)]
const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"run-1","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":1700000000}"#;

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn ol1_the_explorer_replaces_a_link_in_its_output_and_leaves_what_it_points_to() {
    let t = tempfile::tempdir().unwrap();
    let (d, site) = (t.path().join("node"), t.path().join("site"));
    keys::init(&d).unwrap();
    node::record(&d, REQ).unwrap();
    let cfg = Config::parse("org_name = \"X\"\n").unwrap();
    generate(&d, &cfg, &site).unwrap();
    let target = t.path().join("precious");
    for name in ["index.html", "app.js", "style.css", ".entropa-explorer"] {
        std::fs::write(&target, "entropa-gate explorer output\n").unwrap();
        std::fs::rename(site.join(name), t.path().join(format!("old-{name}"))).unwrap();
        symlink(&target, site.join(name)).unwrap();
        generate(&d, &cfg, &site).unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "entropa-gate explorer output\n",
            "{name}: written through the link"
        );
        assert!(
            !site.join(name).symlink_metadata().unwrap().is_symlink(),
            "{name} is still a link"
        );
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn ol2_a_work_export_onto_the_node_itself_or_through_a_link_changes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("node");
    keys::init(&d).unwrap();
    let issuer = entropa_core::Probe::spawn();
    configure(&d, &issuer.pubkey_hex(), "synthetic-audience", &[]).unwrap();
    let kept = |name: &str| std::fs::read(d.join(name)).unwrap();
    // a stand-in for the work ledger, which the export copies too
    std::fs::create_dir_all(d.join("work")).unwrap();
    std::fs::write(d.join("work").join("records.log"), "a record\n").unwrap();
    let all = || {
        (
            kept("node.pub"),
            kept("work-trust.json"),
            kept("work/records.log"),
        )
    };
    let before = all();
    assert!(
        !before.0.is_empty() && !before.1.is_empty() && !before.2.is_empty(),
        "setup: nothing to lose"
    );
    let _ = export_work(&d, &d);
    assert_eq!(all(), before, "an export onto the node changed its files");
    let (out, target) = (t.path().join("out"), t.path().join("precious"));
    std::fs::create_dir(&out).unwrap();
    std::fs::write(&target, "keep").unwrap();
    symlink(&target, out.join("node.pub")).unwrap();
    let _ = export_work(&d, &out);
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "keep",
        "written through the link"
    );
}

// Unix only: an argument that is not UTF-8 is made from raw bytes
#[cfg(unix)]
#[test]
fn ol3_an_argument_that_is_not_utf8_is_a_usage_error_not_a_panic() {
    use std::os::unix::ffi::OsStringExt;
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .arg("status")
        .arg("--dir")
        .arg(std::ffi::OsString::from_vec(vec![b'n', 0xff]))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn ol4_a_work_export_refuses_a_linked_subdirectory_and_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("node");
    keys::init(&d).unwrap();
    let issuer = entropa_core::Probe::spawn();
    configure(&d, &issuer.pubkey_hex(), "synthetic-audience", &[]).unwrap();
    for sub in ["work", "approvals"] {
        std::fs::create_dir_all(d.join(sub)).unwrap();
        std::fs::write(d.join(sub).join("records.log"), "a record\n").unwrap();
        std::fs::write(d.join(sub).join("checkpoints.log"), "a checkpoint\n").unwrap();
    }
    for sub in ["work", "approvals"] {
        let (out, victim) = (
            t.path().join(format!("out-{sub}")),
            t.path().join(format!("victim-{sub}")),
        );
        std::fs::create_dir(&out).unwrap();
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("records.log"), "keep").unwrap();
        symlink(&victim, out.join(sub)).unwrap();
        let answer = export_work(&d, &out);
        assert_eq!(
            std::fs::read_to_string(victim.join("records.log")).unwrap(),
            "keep",
            "{sub}: written through the linked directory"
        );
        assert!(answer.is_err(), "{sub}: a linked directory was accepted");
        let why = answer.unwrap_err().to_string();
        assert!(
            why.contains(&format!("{sub} in the output directory is a link")),
            "{sub}: refused for another reason: {why}"
        );
        assert_eq!(
            std::fs::read_dir(&out).unwrap().count(),
            1,
            "{sub}: a refused export wrote part of itself"
        );
    }
    // a directory left by an earlier export is written into as before
    let out = t.path().join("out");
    export_work(&d, &out).unwrap();
    export_work(&d, &out).unwrap();
    assert_eq!(
        std::fs::read_to_string(out.join("work").join("records.log")).unwrap(),
        "a record\n"
    );
}
