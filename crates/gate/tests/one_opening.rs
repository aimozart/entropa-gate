//! What a command prints about a ledger comes from one reading of it, also while a writer appends: the count and the root of
//! `work verify` belong to one size, and the explorer's verdict and its table show the same records. Test keys only; no network.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_gate::work::{
    configure, read_work, record_work, set_revocations, verify_extends, verify_work,
};
#[cfg(unix)]
use entropa_gate::{config::Config, explorer, keys, node};
#[cfg(unix)]
use entropa_ledger::Handle;
#[cfg(unix)]
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
const NOW: u64 = 1_700_000_000;

/// A node that may record work: its directory and the token.
#[cfg(unix)]
fn work_node(top: &Path) -> (PathBuf, Vec<u8>) {
    let dir = top.join("node");
    keys::init(&dir).unwrap();
    let issuer = Probe::spawn();
    let subjects = [("bob", Handle::BuilderAgent)];
    configure(&dir, &issuer.pubkey_hex(), "synthetic-audience", &subjects).unwrap();
    set_revocations(&dir, &empty_revocations(&issuer, NOW)).unwrap();
    let claims = Claims {
        token_id: format!("{:032x}", 2),
        subject: "bob".into(),
        tier: Tier::T1,
        corpora: vec![],
        actions: vec!["record:finding".into()],
        spend_cap: 0,
        rate_cap: 120,
        not_before: NOW - 60,
        expiry: NOW + 86_400,
        audience: "synthetic-audience".into(),
        parent: None,
    };
    let token = issue_a(&issuer, &claims).unwrap();
    (dir, token)
}

#[cfg(unix)]
fn event(i: u64) -> String {
    format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low"}}"#)
}

/// Takes the ledger folder `l` back to where a writer has written its last record and not yet the checkpoint over it; what is
/// returned puts that checkpoint there a little later.
#[cfg(unix)]
fn checkpoint_on_its_way(l: &Path) -> impl FnOnce() {
    let p = l.join("checkpoints.log");
    let whole = std::fs::read(&p).unwrap();
    let text = std::str::from_utf8(&whole).unwrap();
    let before_last = text.trim_end().rfind('\n').unwrap() + 1;
    std::fs::write(&p, &whole[..before_last]).unwrap();
    move || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(&whole[before_last..]).unwrap();
    }
}

/// `(records, checkpoints, root)` of an OK line.
#[cfg(unix)]
fn parts(line: &str) -> (u64, u64, String) {
    let f = |name: &str| {
        let at = line.split(' ').find_map(|w| w.strip_prefix(name));
        at.unwrap_or_else(|| panic!("no {name} in {line:?}"))
            .to_string()
    };
    let n = |name: &str| f(name).parse().unwrap();
    (n("records="), n("checkpoints="), f("root="))
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo1_the_count_and_the_root_of_a_verify_beside_a_writer_are_one_state_of_the_ledger() {
    let t = tempfile::tempdir().unwrap();
    let (dir, token) = work_node(t.path());
    let mut states = BTreeMap::new();
    let first = record_work(&dir, &token, &event(0), NOW + 1).unwrap();
    states.insert(first.size, first.root);
    let mut lines = Vec::new();
    std::thread::scope(|s| {
        let writer = s.spawn(|| {
            let mut made = Vec::new();
            for i in 1..60 {
                let r = record_work(&dir, &token, &event(i), NOW + 1 + i).unwrap();
                made.push((r.size, r.root));
            }
            made
        });
        while !writer.is_finished() {
            // a look between a record and its checkpoint is refused; only what is called OK is judged here
            lines.extend(verify_work(&dir).ok());
        }
        states.extend(writer.join().unwrap());
    });
    assert!(lines.len() >= 5, "only {} looks were OK", lines.len());
    let mut wrong = Vec::new();
    for l in &lines {
        let (records, checkpoints, root) = parts(l);
        if states.get(&records) != Some(&root) || checkpoints != records {
            wrong.push(format!("{records}:{root}"));
        } else if let Err(e) = verify_extends(&dir, records, &root) {
            wrong.push(format!("{records}: {e:?}"));
        }
    }
    let (n, all) = (wrong.len(), lines.len());
    assert!(wrong.is_empty(), "{n} of {all} are no state: {wrong:#?}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo2_a_ledger_at_rest_says_what_it_said_before() {
    let t = tempfile::tempdir().unwrap();
    let (dir, token) = work_node(t.path());
    let e = |r: Result<String, _>| format!("{:?}", r.map_err(|e: entropa_gate::GateError| e));
    // no ledger yet: an empty one, which extends nothing
    assert_eq!(
        verify_work(&dir).unwrap(),
        "OK records=0 checkpoints=0 root="
    );
    assert!(read_work(&dir).unwrap().is_empty());
    assert_eq!(
        e(verify_extends(&dir, 1, &"0".repeat(64))),
        r#"Err(Verify("the ledger does not open"))"#
    );
    let mut r = Vec::new();
    for i in 0..3 {
        r.push(record_work(&dir, &token, &event(i), NOW + 1 + i).unwrap());
    }
    let line = format!("OK records=3 checkpoints=3 root={}", r[2].root);
    assert_eq!(verify_work(&dir).unwrap(), line);
    assert_eq!(read_work(&dir).unwrap().len(), 3);
    for (n, r) in (1..).zip(&r) {
        assert_eq!(
            verify_extends(&dir, n, &r.root).unwrap(),
            format!("{line} extends={n}")
        );
    }
    let short = r#"Err(Verify("the ledger is shorter than the one verified before"))"#;
    assert_eq!(e(verify_extends(&dir, 4, &r[2].root)), short);
    assert_eq!(e(verify_extends(&dir, 0, &r[2].root)), short);
    assert_eq!(
        e(verify_extends(&dir, 2, &r[2].root)),
        r#"Err(Verify("the ledger does not extend the one verified before"))"#
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo3_the_explorers_verdict_and_its_table_beside_a_writer_show_the_same_records() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("node");
    keys::init(&dir).unwrap();
    let cfg = Config::parse("org_name = \"Synthetic\"").unwrap();
    let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    node::record(&dir, decision).unwrap();
    let (mut wrong, mut judged) = (Vec::new(), 0);
    std::thread::scope(|s| {
        let writer = s.spawn(|| {
            for _ in 0..150 {
                node::record(&dir, decision).unwrap();
            }
        });
        while !writer.is_finished() {
            let out = t.path().join("page");
            // a page is also made of a look between a record and its checkpoint: it says FAIL and shows no record
            let page = explorer::generate(&dir, &cfg, &out).unwrap();
            if !page.verified {
                continue;
            }
            judged += 1;
            let html = std::fs::read_to_string(out.join("index.html")).unwrap();
            let said = format!(
                "OK</strong> <span>OK records={0} checkpoints={0}<",
                page.shown
            );
            if !html.contains(&said) {
                wrong.push(page.shown);
            }
        }
    });
    assert!(judged >= 5, "only {judged} pages were OK");
    let n = wrong.len();
    assert!(wrong.is_empty(), "{n} of {judged} pages: {wrong:?}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo4_a_checkpoint_on_its_way_is_waited_for_by_every_command_that_shows_a_ledger() {
    let t = tempfile::tempdir().unwrap();
    let (dir, token) = work_node(t.path());
    let mut last = None;
    for i in 0..3 {
        last = Some(record_work(&dir, &token, &event(i), NOW + 1 + i).unwrap());
    }
    let last = last.unwrap();
    let line = format!("OK records=3 checkpoints=3 root={}", last.root);
    let beside = |sub: &str, look: &dyn Fn()| {
        let goes_on = checkpoint_on_its_way(&dir.join(sub));
        std::thread::scope(|s| {
            s.spawn(goes_on);
            look();
        });
    };
    beside("work", &|| assert_eq!(verify_work(&dir).unwrap(), line));
    beside("work", &|| {
        let said = verify_extends(&dir, 3, &last.root).unwrap();
        assert_eq!(said, format!("{line} extends=3"));
    });
    beside("work", &|| assert_eq!(read_work(&dir).unwrap().len(), 3));

    let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    for _ in 0..3 {
        node::record(&dir, decision).unwrap();
    }
    let cfg = Config::parse("org_name = \"Synthetic\"").unwrap();
    beside("ledger", &|| {
        let page = explorer::generate(&dir, &cfg, &t.path().join("page")).unwrap();
        assert_eq!((page.verified, page.shown), (true, 3));
    });
    beside("ledger", &|| {
        assert_eq!(node::verify(&dir).unwrap(), "OK records=3 checkpoints=3");
    });
}
