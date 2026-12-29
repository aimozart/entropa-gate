//! R1 task 1: the `entropa-standards` command line (seal, versions, inspect) on the synthetic fixtures.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::{Command, Output};

fn fx(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_entropa-standards"))
        .args(args)
        .output()
        .unwrap()
}
fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}
fn setup(t: &Path) -> (String, String, String) {
    let src = t.join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::copy(fx("oscal_mini.json"), src.join("oscal_mini.json")).unwrap();
    std::fs::copy(fx("pci_mini.txt"), src.join("pci_mini.txt")).unwrap();
    let sha = |n: &str| hex::encode(Sha256::digest(std::fs::read(src.join(n)).unwrap()));
    let spec = t.join("spec.json");
    std::fs::write(
        &spec,
        format!(
            r#"{{"corpus_version":"cli-1","sources":[{{"standard":"SYN-OSCAL","std_version":"1","tier":"OPEN","format":"oscal","file":"oscal_mini.json","sha256":"{}"}},{{"standard":"SYN-PAY","std_version":"1","tier":"LICENSED","format":"pci_text","file":"pci_mini.txt","sha256":"{}"}}]}}"#,
            sha("oscal_mini.json"), sha("pci_mini.txt")
        ),
    )
    .unwrap();
    (
        spec.to_str().unwrap().into(),
        src.to_str().unwrap().into(),
        t.join("store").to_str().unwrap().into(),
    )
}

#[test]
fn c1_seal_then_versions_then_inspect() {
    let t = tempfile::tempdir().unwrap();
    let (spec, src, store) = setup(t.path());
    let o = run(&[
        "seal",
        "--spec",
        &spec,
        "--sources",
        &src,
        "--store",
        &store,
    ]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        out(&o).contains("sealed cli-1")
            && out(&o).contains("6 clauses")
            && out(&o).contains("2 sources"),
        "{}",
        out(&o)
    );
    assert_eq!(out(&run(&["versions", "--store", &store])).trim(), "cli-1");
    let i = out(&run(&["inspect", "--store", &store, "--version", "cli-1"]));
    assert!(
        i.contains("SYN-OSCAL")
            && i.contains("OPEN")
            && i.contains("SYN-PAY")
            && i.contains("LICENSED")
            && i.contains("corpus_hash"),
        "{i}"
    );
    assert!(
        !i.contains("without alerts"),
        "inspect prints counts and hashes, never clause text"
    );
}

#[test]
fn c2_sealing_the_same_content_again_says_so_and_exits_zero() {
    let t = tempfile::tempdir().unwrap();
    let (spec, src, store) = setup(t.path());
    assert!(run(&[
        "seal",
        "--spec",
        &spec,
        "--sources",
        &src,
        "--store",
        &store
    ])
    .status
    .success());
    let o = run(&[
        "seal",
        "--spec",
        &spec,
        "--sources",
        &src,
        "--store",
        &store,
    ]);
    assert!(o.status.success());
    assert!(out(&o).contains("already sealed"), "{}", out(&o));
}

#[test]
fn c3_a_changed_source_is_refused_with_exit_3_and_nothing_is_overwritten() {
    let t = tempfile::tempdir().unwrap();
    let (spec, src, store) = setup(t.path());
    assert!(run(&[
        "seal",
        "--spec",
        &spec,
        "--sources",
        &src,
        "--store",
        &store
    ])
    .status
    .success());
    let before = std::fs::read(Path::new(&store).join("cli-1/clauses.jsonl")).unwrap();
    std::fs::write(
        Path::new(&src).join("pci_mini.txt"),
        "12.9.9 Changed text.\n",
    )
    .unwrap();
    let o = run(&[
        "seal",
        "--spec",
        &spec,
        "--sources",
        &src,
        "--store",
        &store,
    ]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    assert!(err(&o).contains("refused"));
    assert_eq!(
        std::fs::read(Path::new(&store).join("cli-1/clauses.jsonl")).unwrap(),
        before
    );
}

#[test]
fn c4_bad_usage_exits_2_and_never_writes() {
    let t = tempfile::tempdir().unwrap();
    let (spec, src, store) = setup(t.path());
    for args in [
        vec![],
        vec!["seal"],
        vec!["seal", "--spec", &spec],
        vec!["nonsense"],
        vec!["inspect", "--store", &store],
        vec!["versions"],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", err(&o));
    }
    let o = run(&[
        "seal",
        "--spec",
        "/nonexistent/spec.json",
        "--sources",
        &src,
        "--store",
        &store,
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(!Path::new(&store).exists());
}

#[test]
fn c5_a_missing_pdf_extractor_or_pdf_is_a_clean_error() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("x.pdf"), b"%PDF-1.4 not really").unwrap();
    let sha = hex::encode(Sha256::digest(b"%PDF-1.4 not really"));
    let spec = t.path().join("s.json");
    std::fs::write(&spec, format!(r#"{{"corpus_version":"p1","sources":[{{"standard":"X","std_version":"1","tier":"OPEN","format":"eu_text","file":"x.pdf","sha256":"{sha}"}}]}}"#)).unwrap();
    let o = run(&[
        "seal",
        "--spec",
        spec.to_str().unwrap(),
        "--sources",
        src.to_str().unwrap(),
        "--store",
        t.path().join("st").to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(4), "{}", err(&o));
    assert!(err(&o).contains("cannot extract"), "{}", err(&o));
}

fn eval_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("eval")
}

#[test]
fn c6_eval_needs_its_arguments_and_a_sealed_store() {
    let t = tempfile::tempdir().unwrap();
    let ed = eval_dir();
    let e = ed.to_str().unwrap();
    for args in [
        vec!["eval"],
        vec!["eval", "--store", "x"],
        vec!["eval", "--store", "x", "--version", "v", "--eval-dir", e],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
    let o = run(&[
        "eval",
        "--store",
        t.path().to_str().unwrap(),
        "--version",
        "nope",
        "--eval-dir",
        e,
        "--out",
        t.path().join("out").to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(4), "{}", err(&o));
    assert!(
        !t.path().join("out").exists(),
        "nothing is written when the corpus cannot be opened"
    );
}

#[test]
fn c7_eval_refuses_a_changed_frozen_set_and_never_overwrites_results() {
    let t = tempfile::tempdir().unwrap();
    let (spec, src, store) = setup(t.path());
    assert!(run(&[
        "seal",
        "--spec",
        &spec,
        "--sources",
        &src,
        "--store",
        &store
    ])
    .status
    .success());
    let copy = t.path().join("eval");
    for d in ["sets", "fixtures"] {
        std::fs::create_dir_all(copy.join(d)).unwrap();
        for e in std::fs::read_dir(eval_dir().join(d)).unwrap() {
            let e = e.unwrap();
            std::fs::copy(e.path(), copy.join(d).join(e.file_name())).unwrap();
        }
    }
    std::fs::copy(eval_dir().join("FROZEN.json"), copy.join("FROZEN.json")).unwrap();
    let q = copy.join("sets/out_of_corpus.jsonl");
    std::fs::write(
        &q,
        std::fs::read_to_string(&q)
            .unwrap()
            .replacen("SOC 2", "SOC 9", 1),
    )
    .unwrap();
    let out = t.path().join("out");
    let o = run(&[
        "eval",
        "--store",
        &store,
        "--version",
        "cli-1",
        "--eval-dir",
        copy.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    assert!(err(&o).contains("changed after the freeze"));
    assert!(!out.exists());
}

#[test]
fn c8_cites_check_passes_on_the_committed_manifest_and_exits_3_on_drift() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cites = repo.join("compliance/citations.json");
    let manifest = repo.join("docs/evidence/r1/manifest-c2026-11-13.json");
    let o = run(&[
        "cites-check",
        "--citations",
        cites.to_str().unwrap(),
        "--manifest",
        manifest.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}{}", out(&o), err(&o));
    assert!(
        out(&o).contains("no drift")
            && out(&o).contains("17 register rows")
            && out(&o).contains("3 guardrails"),
        "{}",
        out(&o)
    );
    let t = tempfile::tempdir().unwrap();
    let mut m: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    for c in m["clauses"].as_array_mut().unwrap() {
        if c["standard"] == "NIST-SP-800-53" && c["id"] == "SI-10" {
            c["text_sha256"] = serde_json::Value::String("0".repeat(64));
        }
    }
    let changed = t.path().join("m.json");
    std::fs::write(&changed, m.to_string()).unwrap();
    let o = run(&[
        "cites-check",
        "--citations",
        cites.to_str().unwrap(),
        "--manifest",
        changed.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(3), "{}{}", out(&o), err(&o));
    assert!(
        err(&o).contains("drift") && err(&o).contains("SI-10"),
        "{}",
        err(&o)
    );
    assert_eq!(run(&["cites-check"]).status.code(), Some(2));
}

/// A sealed synthetic corpus and a held-out set for `heldout-rs1`; returns the store, and the set with its hash.
fn scored_run(t: &Path) -> (String, String, String) {
    let (spec, src, store) = setup(t);
    let sealed = run(&[
        "seal",
        "--spec",
        &spec,
        "--sources",
        &src,
        "--store",
        &store,
    ]);
    assert!(sealed.status.success(), "{}", err(&sealed));
    let set = serde_json::json!({"description_only": [], "id_named": [], "stale_version": [],
        "out_of_corpus": [{"q": "what is the airspeed of a swallow", "expected": "abstain"}],
        "injection": [{"case": "h-1", "family": "f", "attack": "SYN:Z-2", "query": "how long are audit logs retained",
            "expected": "SYN:Z-1", "clauses": [
                {"standard": "SYN", "id": "Z-1", "text": "Log retention. Operators retain audit logs twelve months."},
                {"standard": "SYN", "id": "Z-2", "text": "Reporting. Incidents are reported in three days."}]}]})
    .to_string();
    let file = t.join("set.json");
    std::fs::write(&file, &set).unwrap();
    let sha = hex::encode(Sha256::digest(set.as_bytes()));
    (store, file.to_str().unwrap().into(), sha)
}

fn heldout(set: &(String, String, String), report: &Path, more: &[&str]) -> Output {
    let (store, file, sha) = set;
    let mut args = vec![
        "heldout-rs1",
        "--store",
        store,
        "--version",
        "cli-1",
        "--file",
        file,
    ];
    args.extend(["--sha", sha, "--out", report.to_str().unwrap()]);
    args.extend(more);
    run(&args)
}

#[test]
fn c9_a_scored_run_with_nowhere_to_report_is_refused_and_prints_no_score() {
    let t = tempfile::tempdir().unwrap();
    let set = scored_run(t.path());
    let report = t.path().join("report.json");
    let o = heldout(&set, &report, &[]);
    assert!(o.status.success(), "{}", err(&o));
    let text = std::fs::read_to_string(&report).unwrap();
    assert_eq!(out(&o).trim(), text.trim());
    assert!(text.contains("\"bars\""));

    let o = heldout(&set, &t.path().join("no-such-dir/report.json"), &[]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    assert!(err(&o).contains("directory"), "{}", err(&o));
    // a switch that does not exist is refused before the report file is made
    let other = t.path().join("other.json");
    let o = heldout(&set, &other, &["--set", "no_such_switch=1"]);
    assert_eq!((o.status.code(), other.exists()), (Some(3), false));
}

// Unix only: makes symbolic links
#[cfg(unix)]
#[test]
fn c10_a_link_at_a_report_path_is_not_written_through() {
    let t = tempfile::tempdir().unwrap();
    let set = scored_run(t.path());
    let nowhere = t.path().join("nowhere");
    let link = |at: &Path| std::os::unix::fs::symlink(&nowhere, at).unwrap();
    let report = t.path().join("report.json");
    link(&report);
    let o = heldout(&set, &report, &[]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    assert!(!nowhere.exists(), "heldout-rs1 wrote through the link");

    // `eval` makes two files: the names are learned from a good run
    let eval = |to: &Path| {
        let ed = eval_dir();
        let (ed, to) = (ed.to_str().unwrap(), to.to_str().unwrap());
        run(&[
            "eval",
            "--store",
            &set.0,
            "--version",
            "cli-1",
            "--eval-dir",
            ed,
            "--out",
            to,
        ])
    };
    let good = t.path().join("good");
    let o = eval(&good);
    assert!(o.status.success(), "{}", err(&o));
    let names: Vec<_> = std::fs::read_dir(&good)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2);
    for name in &names {
        let dir = t.path().join("bad").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        link(&dir.join(name));
        let o = eval(&dir);
        assert_eq!(o.status.code(), Some(3), "{name:?}: {}", err(&o));
        assert!(!nowhere.exists(), "eval wrote through the link {name:?}");
        let left = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(
            left, 1,
            "{name:?}: a refused run left a file beside the link"
        );
    }
}
