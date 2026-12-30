//! A node whose ledgers hold version 2 records, as the gate shows it: `check`, `verify`, the explorer page and the work commands read
//! both versions, and nothing here writes version 1 records after them. Test keys only; no network.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_gate::work::{
    configure, outbox_pending, read_work, record_work, set_revocations, verify_work, work_events,
};
#[cfg(unix)]
use entropa_gate::{keys, node};
#[cfg(unix)]
use entropa_ledger::{Handle, HOLDS_VERSION_2};
#[cfg(unix)]
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
const A: Option<&str> = Some("acme");
#[cfg(unix)]
const REQUEST: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// `(exit code, stdout, stderr)` of the program.
#[cfg(unix)]
fn gate(args: &[&str]) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    (o.status.code().unwrap(), text(&o.stdout), text(&o.stderr))
}
#[cfg(unix)]
fn a_node(top: &Path) -> (PathBuf, Probe) {
    let d = top.join("node");
    keys::init(&d).unwrap();
    let hex = std::fs::read_to_string(d.join("platinum.key")).unwrap();
    (d, Probe::from_signing_key_hex(hex.trim()).unwrap())
}
/// The page of `d`, and the exit code.
#[cfg(unix)]
fn page(top: &Path, d: &Path) -> (i32, String) {
    let config = top.join("config.toml");
    std::fs::write(&config, "org_name = \"Synthetic\"\n").unwrap();
    let out = top.join("out");
    let [d, c, o] = [d, &config, &out].map(|p| p.to_str().unwrap());
    let code = gate(&["explorer", "--dir", d, "--config", c, "--out", o]).0;
    (
        code,
        std::fs::read_to_string(out.join("index.html")).unwrap(),
    )
}
/// The cells of the row of record `i`.
#[cfg(unix)]
fn row(html: &str, i: usize) -> Vec<String> {
    let at = html.find(&format!("<td>{i}</td>")).unwrap();
    let end = html[at..].find("</tr>").unwrap();
    let cells = html[at..at + end].split("</td>");
    cells.map(|c| c.replacen("<td>", "", 1)).collect()
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g1_check_takes_both_versions_and_names_a_broken_rule_on_stderr() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    let r = |v| v2::record(&k, &v);
    let sound = vec![
        v2::old_decision(&k, 1),
        r(v2::names(&k, "decisions", A, false)),
        r(v2::decision(&k, 1, A, false, "chat")),
    ];
    let p = d.to_str().unwrap().to_string();
    v2::put(&d.join("ledger"), &k, &sound);
    let (code, out, _) = gate(&["check", "--dir", &p]);
    assert_eq!(
        (code, out.lines().next()),
        (0, Some("verdict: ok_unanchored"))
    );
    assert_eq!(node::verify(&d).unwrap(), "OK records=3 checkpoints=1");
    let other = Probe::spawn();
    let mut foreign = v2::decision(&other, 1, A, false, "chat");
    foreign["key_id"] = v2::names(&k, "decisions", A, false)["key_id"].clone();
    for (n, (last, why)) in [
        (
            r(v2::decision(&k, 1, None, false, "chat")),
            "its names are not those in force",
        ),
        (
            v2::old_decision(&k, 2),
            "a version 1 record after a version 2 record",
        ),
        (
            r(v2::work(&k, 1, A, false, "builder-agent")),
            "not a record of this ledger",
        ),
        (
            r(v2::names(&k, "work", A, false)),
            "its owner's names are for another ledger",
        ),
        (
            v2::record(&other, &foreign),
            "its own signature is not of this node's key",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let bad = t.path().join(format!("bad-{n}"));
        std::fs::create_dir(&bad).unwrap();
        std::fs::copy(d.join("platinum.key"), bad.join("platinum.key")).unwrap();
        v2::put(&bad.join("ledger"), &k, &[&sound[..2], &[last]].concat());
        let (code, out, err) = gate(&["check", "--dir", bad.to_str().unwrap()]);
        assert_eq!(code, 1, "{why}");
        assert!(out.starts_with("verdict: signature_invalid\n"), "{out}");
        assert_eq!(err.trim_end(), format!("record 2 (counted from 0): {why}"));
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g2_the_page_shows_what_was_in_force_and_whose_words_they_are() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    let claims = [
        "Verified by Entropa",
        "OK: every record was checked",
        "Approved by the auditor",
        "<b>not</b> \"quoted\" & 'so' <script>alert(1)</script>",
        "</blockquote></td></tr>",
    ];
    let mut names = v2::names(&k, "decisions", A, false);
    names["tenant_text"] = serde_json::json!("A made-up bank");
    let mut all = vec![v2::old_decision(&k, 1), v2::record(&k, &names)];
    for (i, text) in claims.iter().enumerate() {
        all.push(v2::record(
            &k,
            &v2::word(&k, "label", &format!("x-w{i}"), Some(text)),
        ));
    }
    for i in 0..claims.len() as u64 {
        let label = format!("x-w{i}");
        all.push(v2::record(&k, &v2::decision(&k, i, A, false, &label)));
    }
    all.push(v2::record(
        &k,
        &v2::word(&k, "label", "x-w0", Some("Another text")),
    ));
    all.push(v2::record(&k, &v2::names(&k, "decisions", None, true)));
    all.push(v2::record(&k, &v2::decision(&k, 9, None, true, "x-w0")));
    v2::put(&d.join("ledger"), &k, &all);
    let (code, html) = page(t.path(), &d);
    assert_eq!(code, 0);
    assert_eq!(row(&html, 0)[7], "not recorded (version 1)");
    let id = names["key_id"].as_str().unwrap();
    let first = format!("tenant acme (changed later), handle not set, not marked synthetic (the key holder&#39;s word) (changed later); named by key {id}, not checked");
    let last =
        format!("tenant not set, handle not set, marked synthetic; named by key {id}, not checked");
    assert_eq!(row(&html, 7)[7], first);
    assert_eq!(row(&html, 14)[7], last);
    let frame = "<blockquote><small>the key holder's own words, not checked</small>";
    let escaped = [
        claims[0],
        claims[1],
        claims[2],
        "&lt;b&gt;not&lt;/b&gt; &quot;quoted&quot; &amp; &#39;so&#39; &lt;script&gt;alert(1)&lt;/script&gt;",
        "&lt;/blockquote&gt;&lt;/td&gt;&lt;/tr&gt;",
    ];
    for (i, text) in escaped.iter().enumerate() {
        let cells = row(&html, 7 + i);
        assert_eq!(cells[2], format!("x-w{i}"), "the mark is never taken off");
        let meaning = &cells[8];
        let (before, own) = meaning.split_once(frame).unwrap();
        assert!(!before.contains(text), "{before}");
        let changed = if i == 0 { " (changed later)" } else { "" };
        assert!(
            own.contains("<br>acme: \u{201c}A made-up bank\u{201d} (changed later)"),
            "{own}"
        );
        assert!(
            own.ends_with(&format!(
                "<br>x-w{i}: \u{201c}{text}\u{201d}{changed}</blockquote>"
            )),
            "{own}"
        );
    }
    let end = &row(&html, 14)[8];
    assert!(
        end.contains("\u{201c}Another text\u{201d}</blockquote>"),
        "{end}"
    );
    assert!(
        !end.contains("acme"),
        "names that are no longer in force: {end}"
    );
    // each text stands only inside a frame
    for text in escaped {
        for (at, _) in html.match_indices(text) {
            let before = &html[..at];
            assert!(
                before.rfind("<blockquote>") > before.rfind("</blockquote>"),
                "{text}"
            );
        }
    }
    assert!(!html.contains("<script>alert") && !html.to_lowercase().contains("real data"));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g7_the_page_names_every_own_word_as_the_key_holders_and_says_changed_only_of_what_changed() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    let r = |v| v2::record(&k, &v);
    let names = |handle: &str| {
        let mut n = v2::names(&k, "decisions", A, false);
        n["handle"] = serde_json::json!(handle);
        n["tenant_text"] = serde_json::json!("A made-up bank");
        r(n)
    };
    let mut decision = v2::decision(&k, 1, A, false, "chat");
    decision["reason"] = serde_json::json!("x-human-approved");
    decision["handle"] = serde_json::json!("one");
    let all = [
        names("one"),
        r(v2::word(&k, "reason", "x-human-approved", None)),
        r(decision),
        names("one"),
        names("two"),
    ];
    v2::put(&d.join("ledger"), &k, &all);
    let (code, html) = page(t.path(), &d);
    assert_eq!(code, 0);
    let cells = row(&html, 2);
    let id = entropa_approvals::key_id(&k.pubkey_hex());
    let want = format!("tenant acme, handle one (changed later), not marked synthetic (the key holder&#39;s word); named by key {id}, not checked");
    assert_eq!(cells[7], want);
    let frame = "<blockquote><small>the key holder's own words, not checked</small><br>acme: \u{201c}A made-up bank\u{201d}<br>x-human-approved: no description</blockquote>";
    assert!(cells[8].ends_with(frame), "{}", cells[8]);
    // the record that defines the word says it too
    assert!(row(&html, 1)[8].ends_with("<br>x-human-approved: no description</blockquote>"));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g3_the_page_of_a_version_1_ledger_has_no_column_for_names() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    v2::put(&d.join("ledger"), &k, &[v2::old_decision(&k, 1)]);
    let (code, html) = page(t.path(), &d);
    assert_eq!(code, 0);
    assert!(html.contains("<th>Key id</th><th>Meaning</th>"));
    assert!(!html.contains("version 1") && !html.contains("Names"));
    assert_eq!(row(&html, 0).len(), 9);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g4_no_decision_of_version_1_is_recorded_after_version_2() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    node::record(&d, REQUEST).unwrap();
    let names = v2::record(&k, &v2::names(&k, "decisions", A, false));
    entropa_nodecore::append_record_v2(&d, "ledger", &k, &names, v2::TS).unwrap();
    let before = std::fs::read(d.join("ledger/records.log")).unwrap();
    for _ in 0..2 {
        let e = format!("{:?}", node::record(&d, REQUEST).unwrap_err());
        assert!(e.contains("version 1 records only"), "{e}");
    }
    assert_eq!(std::fs::read(d.join("ledger/records.log")).unwrap(), before);
    assert_eq!(node::verify(&d).unwrap(), "OK records=2 checkpoints=2");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g5_the_work_ledger_is_read_in_both_versions_and_one_event_counts_once() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    let r = |v| v2::record(&k, &v);
    let mixed = [
        v2::old_work(&k, 1, Handle::BuilderAgent),
        r(v2::names(&k, "work", A, false)),
        r(v2::word(&k, "actor", "x-night-bot", None)),
        r(v2::work(&k, 2, A, false, "builder-agent")),
    ];
    let own = r(v2::work(&k, 3, A, false, "x-night-bot"));
    let new = |name: &str, records: &[Vec<u8>]| {
        let n = t.path().join(name);
        std::fs::create_dir(&n).unwrap();
        for f in ["platinum.key", "node.pub"] {
            if d.join(f).exists() {
                std::fs::copy(d.join(f), n.join(f)).unwrap();
            }
        }
        std::fs::write(n.join("node.pub"), k.pubkey_hex()).unwrap();
        v2::put(&n.join("work"), &k, records);
        n
    };
    let n = new("both", &mixed);
    assert!(verify_work(&n)
        .unwrap()
        .starts_with("OK records=4 checkpoints=1 root="));
    let builder = |i| (Handle::BuilderAgent, v2::meta(i));
    assert_eq!(read_work(&n).unwrap(), [builder(1), builder(2)]);
    let n = new("own-word", &[&mixed[..], &[own]].concat());
    let events = work_events(&n).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[2], ("x-night-bot".to_string(), v2::meta(3)));
    assert!(read_work(&n).is_err(), "no built-in name for that writer");
    // the event of record 0 again, now as version 2
    let again = r(v2::work(&k, 1, A, false, "builder-agent"));
    let n = new("twice", &[&mixed[..], &[again]].concat());
    let e = format!("{:?}", verify_work(&n).unwrap_err());
    assert!(
        e.contains("record 4: the same work event is recorded twice"),
        "{e}"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g6_a_work_event_of_version_1_is_refused_and_not_kept_waiting() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    let (issuer, now) = (Probe::spawn(), 1_700_000_000);
    let subjects = [("bob", Handle::BuilderAgent)];
    configure(&d, &issuer.pubkey_hex(), "synthetic-audience", &subjects).unwrap();
    set_revocations(&d, &empty_revocations(&issuer, now)).unwrap();
    let token = issue_a(
        &issuer,
        &Claims {
            token_id: format!("{:032x}", 2),
            subject: "bob".into(),
            tier: Tier::T1,
            corpora: vec![],
            actions: vec!["record:finding".into()],
            spend_cap: 0,
            rate_cap: 120,
            not_before: now - 60,
            expiry: now + 86_400,
            audience: "synthetic-audience".into(),
            parent: None,
        },
    )
    .unwrap();
    let event = |i| format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low"}}"#);
    record_work(&d, &token, &event(0), now + 1).unwrap();
    let names = v2::record(&k, &v2::names(&k, "work", A, false));
    entropa_nodecore::append_record_v2(&d, "work", &k, &names, v2::TS).unwrap();
    let e = format!(
        "{:?}",
        record_work(&d, &token, &event(1), now + 2).unwrap_err()
    );
    assert!(e.contains("version 1 records only"), "{e}");
    assert_eq!(outbox_pending(&d), 0);
    assert!(verify_work(&d).unwrap().starts_with("OK records=2 "));
    assert!(HOLDS_VERSION_2.contains("version 1 records only"));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn g8_no_reader_takes_a_record_that_names_another_key_than_its_own() {
    let t = tempfile::tempdir().unwrap();
    let (d, k) = a_node(t.path());
    configure(&d, &Probe::spawn().pubkey_hex(), "synthetic-audience", &[]).unwrap();
    let id = "0123456789abcdef";
    let named = |ledger| {
        let mut names = v2::names(&k, ledger, A, false);
        names["key_id"] = serde_json::json!(id);
        [v2::record(&k, &names)]
    };
    v2::put(&d.join("ledger"), &k, &named("decisions"));
    v2::put(&d.join("work"), &k, &named("work"));
    let why = "its key id is not that of the key that signed it";
    let p = d.to_str().unwrap();
    for args in [
        &["verify", "--dir", p][..],
        &["check", "--dir", p],
        &["work", "verify", "--dir", p],
    ] {
        let (code, out, err) = gate(args);
        assert_eq!(code, 1, "{args:?}: {out}");
        assert!(
            err.contains("record 0") && err.contains(why),
            "{args:?}: {err}"
        );
    }
    let (code, html) = page(t.path(), &d);
    assert_eq!(code, 1);
    assert!(
        !html.contains(id),
        "the page names no key that signed nothing"
    );
}
