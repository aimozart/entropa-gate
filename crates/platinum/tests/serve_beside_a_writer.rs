//! The server's verify and export beside another program that is always between a record and its checkpoint when a copy is made. When a
//! second copy finds a newer checkpoint and again one record above it, the answer is the part that this checkpoint covers, and it says that
//! newer records are being written. Every number in it is that size. What the other program does between two copies is done in the pause
//! hook, so nothing here is a race. Fake witness on loopback, synthetic keys only.
#![cfg(unix)] // makes a node key file, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_platinum::serve::router_with_read_pause;
use entropa_platinum::{init, load_probe_for, Ledger};
use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
/// Only against hanging: what a test claims is the answer and the number of copies.
const HANGS: Duration = Duration::from_secs(20);
const NOT_COVERED: &str = "the last checkpoint does not cover every record";

/// A node whose ledger is given line by line.
struct Lines {
    dir: PathBuf,
    records: Vec<String>,
    checkpoints: Vec<String>,
}
impl Lines {
    fn new(tag: &str, n: usize) -> Lines {
        let of_this_call = &entropa_core::Probe::spawn().pubkey_hex()[..16];
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("beside-{tag}-{of_this_call}"));
        init(&dir).unwrap();
        let signer = load_probe_for(&dir, Ledger::Decisions).unwrap().0;
        for _ in 0..n {
            entropa_platinum::log_with(&dir, &signer, DEC).unwrap();
        }
        let lines = |f: &str| -> Vec<String> {
            let text = std::fs::read_to_string(dir.join("ledger").join(f)).unwrap();
            text.split_inclusive('\n').map(String::from).collect()
        };
        let (records, checkpoints) = (lines("records.log"), lines("checkpoints.log"));
        Lines {
            dir,
            records,
            checkpoints,
        }
    }
    fn hold(&self, records: usize, checkpoints: usize) {
        for (f, text) in [
            ("records.log", self.records[..records].concat()),
            ("checkpoints.log", self.checkpoints[..checkpoints].concat()),
        ] {
            std::fs::write(self.dir.join("ledger").join(f), text).unwrap();
        }
    }
}
fn add(dir: &std::path::Path, name: &str, text: &str) {
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("ledger").join(name))
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}
/// Asks the server; `between` is done while each copy is there, with the number of the copy. Status, text, number of copies, time.
async fn ask(
    l: &Lines,
    path: &str,
    between: impl Fn(usize) + Send + Sync + 'static,
) -> (StatusCode, String, usize, Duration) {
    let signer = load_probe_for(&l.dir, Ledger::Decisions).unwrap().0;
    let copies = Arc::new(AtomicUsize::new(0));
    let seen = copies.clone();
    let no = || Err("no key".to_string());
    let app = router_with_read_pause(
        l.dir.clone(),
        Ok(Arc::new(signer)),
        no(),
        no(),
        Arc::new(move || between(seen.fetch_add(1, Ordering::SeqCst))),
    );
    let start = Instant::now();
    let r = app
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = r.status();
    let b = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&b).to_string();
    (status, text, copies.load(Ordering::SeqCst), start.elapsed())
}
/// What a writer that never rests does while copy `i` is there: the checkpoint of the record that waits, and at once the next record.
fn goes_on(l: &Lines, from: usize) -> impl Fn(usize) + Send + Sync + 'static {
    let (dir, r, c) = (l.dir.clone(), l.records.clone(), l.checkpoints.clone());
    move |i| {
        if from + i + 1 < r.len() {
            add(&dir, "checkpoints.log", &c[from + i]);
            add(&dir, "records.log", &r[from + i + 1]);
        }
    }
}

#[tokio::test]
async fn sb1_beside_a_writer_that_is_always_in_the_middle_the_second_copy_is_answered() {
    for path in ["/v1/verify", "/v1/export"] {
        let l = Lines::new("goes-on", 60);
        l.hold(4, 3);
        let (status, text, copies, took) = ask(&l, path, goes_on(&l, 3)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        assert_eq!(copies, 2, "{path}");
        assert!(took < HANGS, "{path}: {took:?}");
        // the second copy: 4 checkpoints, and 5 records of which the last one waits
        if path == "/v1/verify" {
            assert!(text.starts_with("OK records=4 checkpoints=4"), "{text}");
            assert!(text.contains("newer records are being written"), "{text}");
            continue;
        }
        let v: Value = serde_json::from_str(&text).unwrap();
        let n = |k: &str| v[k].as_array().unwrap().len();
        assert_eq!((n("records"), n("checkpoints")), (4, 4));
        assert_eq!(v["verified"], "OK records=4 checkpoints=4");
        assert_eq!(v["newer_records"], true);
    }
}

#[tokio::test]
async fn sb2_a_level_copy_is_answered_whole_and_says_nothing_of_a_writer() {
    let l = Lines::new("level", 5);
    let (status, text, copies, _) = ask(&l, "/v1/export", |_| {}).await;
    assert_eq!((status, copies), (StatusCode::OK, 1), "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert!(v.get("newer_records").is_none(), "{text}");
    // the first copy is in the middle of an append and the second is not
    l.hold(5, 4);
    let (dir, last) = (l.dir.clone(), l.checkpoints[4].clone());
    let (status, text, copies, _) = ask(&l, "/v1/export", move |i| {
        if i == 0 {
            add(&dir, "checkpoints.log", &last);
        }
    })
    .await;
    assert_eq!((status, copies), (StatusCode::OK, 2), "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["verified"], "OK records=5 checkpoints=5");
    assert!(v.get("newer_records").is_none(), "{text}");
}

#[tokio::test]
async fn sb3_a_record_that_waits_at_rest_is_refused_as_before() {
    let l = Lines::new("rest", 5);
    l.hold(5, 4);
    for path in ["/v1/verify", "/v1/export"] {
        let (status, text, copies, took) = ask(&l, path, |_| {}).await;
        assert_eq!((status, copies), (StatusCode::CONFLICT, 1), "{text}");
        assert!(text.contains(NOT_COVERED), "{text}");
        assert!(took < HANGS, "{took:?}");
    }
}

/// The files change at every copy, and yet no writer of this ledger is at work.
#[tokio::test]
async fn sb4_growth_that_is_not_one_writers_is_refused() {
    type Between = fn(&Lines, usize) -> String;
    let foreign = || format!("{}\n", "ab".repeat(40));
    // what stands above the fourth checkpoint before the first copy, and what comes at every copy
    let faults: [(&str, String, Between); 3] = [
        ("the same record goes on waiting", String::new(), |_, _| {
            "72".into()
        }),
        ("two records wait", String::new(), |l, i| {
            l.records[6 + i].clone()
        }),
        ("a line that is no record", foreign(), |_, _| "72".into()),
    ];
    for (what, first, line) in faults {
        let l = Arc::new(Lines::new("foreign", 60));
        let records = match what {
            "a line that is no record" => 4,
            "two records wait" => 6,
            _ => 5,
        };
        l.hold(records, 4);
        add(&l.dir, "records.log", &first);
        let at = l.clone();
        let (status, text, copies, took) = ask(&l, "/v1/export", move |i| {
            add(&at.dir, "records.log", &line(&at, i));
        })
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{what}: {text}");
        assert!(copies >= 2, "{what}: {copies}");
        assert!(!text.contains("newer"), "{what}: {text}");
        assert!(took < HANGS, "{what}: {took:?}");
    }
}

/// Storage shared between machines can show a checkpoint before its record.
#[tokio::test]
async fn sb5_a_checkpoint_seen_before_its_record_is_no_answer_until_the_record_is_there() {
    let l = Lines::new("shared", 6);
    l.hold(5, 6);
    let (dir, last) = (l.dir.clone(), l.records[5].clone());
    let (status, text, copies, _) = ask(&l, "/v1/verify", move |i| {
        if i == 0 {
            add(&dir, "records.log", &last);
        }
    })
    .await;
    assert_eq!((status, copies), (StatusCode::OK, 2), "{text}");
    assert!(text.starts_with("OK records=6 checkpoints=6"), "{text}");
    l.hold(5, 6);
    let (status, text, ..) = ask(&l, "/v1/verify", |_| {}).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
}

/// Another, older state of the ledger is put in place between two copies.
#[tokio::test]
async fn sb6_a_ledger_that_got_shorter_is_not_answered_from_its_sealed_part() {
    let l = Arc::new(Lines::new("older", 10));
    l.hold(9, 8);
    let at = l.clone();
    let (status, text, ..) = ask(&l, "/v1/export", move |i| {
        if i == 0 {
            at.hold(5, 4);
        }
    })
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert!(text.contains(NOT_COVERED), "{text}");
}

/// The older state goes on from there, a checkpoint and a record at every copy. A checkpoint is newer only above every one that was seen in
/// this answer: below them it is refused, and one above them covers all that was there.
#[tokio::test]
async fn sb7_an_older_state_that_grows_again_is_no_answer_until_it_is_past_what_was_seen() {
    for (seen, passes) in [(40, false), (6, true)] {
        let l = Arc::new(Lines::new("grows-again", 60));
        l.hold(seen + 1, seen);
        let at = l.clone();
        let (status, text, copies, took) = ask(&l, "/v1/verify", move |i| {
            at.hold(i + 5, i + 4);
        })
        .await;
        assert!(took < HANGS, "{took:?}");
        assert!(copies >= 3, "{seen}: {copies}");
        if !passes {
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            assert!(text.contains(NOT_COVERED), "{text}");
            continue;
        }
        // the hook of copy i makes what copy i + 1 finds: 4, 5, 6 and then 7 checkpoints
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(copies, 5, "{text}");
        assert!(text.starts_with("OK records=7 checkpoints=7"), "{text}");
    }
}

/// Another history of the same key, longer than the one that was seen, is put in place between two copies.
#[tokio::test]
async fn sb8_another_history_with_a_higher_checkpoint_is_no_answer() {
    let l = Lines::new("history", 12);
    // the same node begins anew and writes other records
    for f in ["records.log", "checkpoints.log"] {
        std::fs::write(l.dir.join("ledger").join(f), "").unwrap();
    }
    let signer = load_probe_for(&l.dir, Ledger::Decisions).unwrap().0;
    for i in 0..12 {
        let other = DEC.replace(r#""input":"q""#, &format!(r#""input":"other {i}""#));
        entropa_platinum::log_with(&l.dir, &signer, &other).unwrap();
    }
    let read = |f: &str| std::fs::read_to_string(l.dir.join("ledger").join(f)).unwrap();
    let first = |text: String, n: usize| text.split_inclusive('\n').take(n).collect::<String>();
    let other = (
        first(read("records.log"), 9),
        first(read("checkpoints.log"), 8),
    );
    l.hold(6, 5);
    let ledger = l.dir.join("ledger");
    let (status, text, copies, _) = ask(&l, "/v1/export", move |i| {
        if i == 0 {
            std::fs::write(ledger.join("records.log"), &other.0).unwrap();
            std::fs::write(ledger.join("checkpoints.log"), &other.1).unwrap();
        }
    })
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert!(copies >= 2, "{copies}");
    assert!(text.contains(NOT_COVERED), "{text}");
}

/// The checkpoints go on as a writer's do, and what waits above the newest one is no record of this ledger.
#[tokio::test]
async fn sb9_a_waiting_line_that_is_no_record_is_refused_beside_a_newer_checkpoint() {
    let l = Lines::new("no-record", 8);
    l.hold(6, 5);
    let (dir, newer) = (l.dir.clone(), l.checkpoints[5].clone());
    let (status, text, copies, _) = ask(&l, "/v1/verify", move |i| {
        if i == 0 {
            add(&dir, "checkpoints.log", &newer);
            add(&dir, "records.log", &format!("{}\n", "ab".repeat(40)));
        }
    })
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert!(copies >= 2, "{copies}");
    assert!(text.contains("record 6"), "{text}");
}
