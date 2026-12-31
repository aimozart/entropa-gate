//! `entropa-platinum names` and `word`, and a node whose decision ledger takes version 2 records: by command, by the server, and beside
//! other programs. Synthetic data, throwaway keys, no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)] // makes a node key file, and key files are refused off Unix (no owner-only access check there yet)
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_core::{CheckpointSigner, SignError};
use entropa_ledger::{decode_any, AnyEvent, FileStore, LedgerStore};
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use entropa_platinum::serve::{router_with, router_with_lease};
use entropa_platinum::{init, load_probe_for, log_with, Ledger, SharedSigner};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const NAMES: [&str; 5] = ["--tenant", "acme", "--no-handle", "--synthetic", "no"];
const FOR_GOOD: &str = "--auditors-read-v2";

fn folder(tag: &str) -> PathBuf {
    let of_this_call = &entropa_core::Probe::spawn().pubkey_hex()[..16];
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("names-{tag}-{of_this_call}"))
}
fn node(tag: &str) -> PathBuf {
    let d = folder(tag);
    init(&d).unwrap();
    d
}
fn command(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"));
    c.args(args).env_remove("PLATINUM_LEASE_BUCKET");
    c
}
fn run_with(mut c: Command, stdin: &str) -> (i32, String, String) {
    let piped = || (Stdio::piped(), Stdio::piped(), Stdio::piped());
    let (i, o, e) = piped();
    let mut child = c.stdin(i).stdout(o).stderr(e).spawn().unwrap();
    // a command that refuses its call does not read
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let Output {
        status,
        stdout,
        stderr,
    } = child.wait_with_output().unwrap();
    let text = |b| String::from_utf8(b).unwrap();
    (status.code().unwrap(), text(stdout), text(stderr))
}
fn run(d: &Path, cmd: &str, more: &[&str], stdin: &str) -> (i32, String, String) {
    run_with(
        command(&[&[cmd, d.to_str().unwrap()], more].concat()),
        stdin,
    )
}
fn names(d: &Path) {
    let (code, out, err) = run(d, "names", &[&NAMES[..], &[FOR_GOOD]].concat(), "");
    assert_eq!(code, 0, "{out}{err}");
}
fn word(d: &Path, w: &str) {
    let more = [
        "--list",
        "label",
        "--word",
        w,
        "--text",
        "A made-up word",
        "--forever",
    ];
    let (code, out, err) = run(d, "word", &more, "");
    assert_eq!(code, 0, "{out}{err}");
}
fn request(n: u64, label: &str) -> String {
    format!(
        r#"{{"label":"{label}","decision":"allow","reason":"guard_passed","input":"q{n}","output":"a","run_id":"r{n}","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}}"#
    )
}
fn log(d: &Path, n: u64, label: &str) -> (i32, String, String) {
    run(d, "log", &[], &request(n, label))
}
/// Every file of the node, with what is in it.
fn all(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        match p.is_dir() {
            true => v.extend(all(&p)),
            false => v.push((p.clone(), std::fs::read(&p).unwrap())),
        }
    }
    v.sort();
    v
}
/// For every record of a ledger, whether it is of version 2.
fn versions(d: &Path, sub: &str) -> Vec<bool> {
    let s = FileStore::open_read_only(&d.join(sub)).unwrap();
    (0..s.len())
        .map(|i| {
            let r = s.record(i).unwrap();
            let (text, _) = entropa_core::transparency_log::decode_record(&r).unwrap();
            matches!(decode_any(&text).unwrap(), AnyEvent::V2(_))
        })
        .collect()
}
fn sound(d: &Path, records: usize) {
    let (code, out, err) = run(d, "verify", &[], "");
    let first = format!("OK records={records} checkpoints={records}\n");
    assert!(code == 0 && out.starts_with(&first), "{out}{err}");
    let v = versions(d, "ledger");
    let one = v.iter().position(|v| *v).unwrap_or(v.len());
    assert!(
        v[one..].iter().all(|v| *v),
        "version 1 after version 2: {v:?}"
    );
}
fn signer(d: &Path, l: Ledger) -> SharedSigner {
    Arc::new(load_probe_for(d, l).unwrap().0)
}
async fn call(app: &axum::Router, method: &str, path: &str, body: String) -> (StatusCode, String) {
    let r = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::from(body));
    let r = app.clone().oneshot(r.unwrap()).await.unwrap();
    let s = r.status();
    let b = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    (s, String::from_utf8(b.to_vec()).unwrap())
}

#[test]
fn nm1_without_the_last_word_the_commands_show_and_write_nothing() {
    let d = node("nm1");
    assert_eq!(log(&d, 1, "nl_query").0, 0);
    let was = all(&d);
    let (code, out, err) = run(
        &d,
        "names",
        &[&NAMES[..], &["--tenant-text", "Acme Loans"]].concat(),
        "",
    );
    assert_eq!(code, 2, "{err}");
    for part in [
        r#""tenant":"acme""#,
        r#""tenant_text":"Acme Loans""#,
        "cannot be undone",
        "does not know the command `names`",
        "shared storage",
        "cannot see that by itself",
        "not checked",
    ] {
        assert!(out.contains(part), "{part}: {out}");
    }
    assert!(!out.contains("December"), "{out}");
    assert!(
        err.contains("nothing was written") && err.contains(FOR_GOOD),
        "{err}"
    );
    assert!(all(&d) == was);
    names(&d);
    let was = all(&d);
    let (code, out, _) = run(&d, "word", &["--list", "label", "--word", "x-a"], "");
    assert!(code == 2 && out.contains(r#""word":"x-a""#), "{out}");
    assert!(all(&d) == was);
}

#[test]
fn nm2_a_call_that_is_not_said_in_full_is_answered_with_the_usage() {
    let d = node("nm2");
    let was = all(&d);
    let long = [&NAMES[..], &[FOR_GOOD]].concat();
    let with = |more: &[&'static str]| [&long[..], more].concat();
    // the names stand in the decision ledger only, so no ledger can be chosen
    let calls = [
        ("names", vec![]),
        ("names", with(&["--ledger", "work"])),
        ("names", with(&["--ledger", "decisions"])),
        ("names", with(&["--ledger", "evidence"])),
        ("names", with(&["--dir", "elsewhere"])),
        ("names", with(&["more"])),
        ("names", with(&["--forever"])),
        ("word", vec!["--list", "label", "--forever"]),
        ("word", vec!["--list", "none", "--word", "x-a", "--forever"]),
    ];
    for (cmd, more) in calls {
        let (code, out, err) = run(&d, cmd, &more, "");
        assert_eq!((code, out.as_str()), (2, ""), "{cmd} {more:?}");
        assert!(err.contains("usage: entropa-platinum names DIR "), "{err}");
        assert!(err.contains("entropa-platinum word DIR "), "{err}");
    }
    for cmd in ["names", "word"] {
        let (code, _, err) = run_with(command(&[cmd]), "");
        assert!(
            code == 2 && err.contains("usage: entropa-platinum names DIR "),
            "{err}"
        );
    }
    assert!(all(&d) == was);
}

#[test]
fn nm3_a_node_is_named_and_logs_with_own_words_and_says_whose_they_are() {
    let d = node("nm3");
    assert_eq!(log(&d, 1, "nl_query").0, 0);
    names(&d);
    let (code, out, err) = log(&d, 2, "chat");
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["index", "subject_hash", "size", "root"]);
    assert_eq!(v["index"], 2);
    word(&d, "x-loan");
    assert_eq!(log(&d, 3, "x-loan").0, 0);
    sound(&d, 5);
    assert_eq!(versions(&d, "ledger"), [false, true, true, true, true]);
    let (_, out, _) = run(&d, "verify", &[], "");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert_eq!(lines[1], "Unpinned (no key given)");
    let key = entropa_approvals::key_id(&signer(&d, Ledger::Decisions).pubkey_hex());
    let said = format!("the words of the holder of key {key}, not checked");
    assert!(
        lines[2].starts_with(r#"names: tenant "acme", no handle, "#),
        "{out}"
    );
    assert!(lines[2].ends_with(&said), "{out}");
    let (code, out, err) = run(&d, "export-decisions", &[], "");
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v["synthetic"],
        serde_json::json!({"marked_synthetic": 0, "not_marked": 2, "version_1": 1})
    );
    assert_eq!(
        v["records"][4]["own_words_not_checked"][1]["text"],
        "A made-up word"
    );
    // the same names again write nothing
    let was = all(&d);
    let (code, out, _) = run(&d, "names", &[&NAMES[..], &[FOR_GOOD]].concat(), "");
    assert_eq!(
        (code, out.as_str()),
        (0, "already in force: nothing to write\n")
    );
    assert!(all(&d) == was);
}

#[test]
fn nm4_a_node_that_is_not_named_answers_as_before() {
    let d = node("nm4");
    let (code, _, err) = log(&d, 1, "chat");
    assert!(code == 1 && !err.contains("entropa-gate"), "{err}");
    assert_eq!(log(&d, 1, "nl_query").0, 0);
    let (code, out, err) = run(&d, "verify", &[], "");
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(out, "OK records=1 checkpoints=1\nUnpinned (no key given)\n");
    let more = ["--list", "label", "--word", "x-a", "--forever"];
    let (code, _, err) = run(&d, "word", &more, "");
    assert!(
        code == 1 && err.contains("`entropa-platinum names`"),
        "{err}"
    );
    assert_eq!(versions(&d, "ledger"), [false]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nm5_a_word_nobody_defined_is_the_callers_fault_and_the_answer_says_what_to_do() {
    let d = node("nm5");
    let no = || Err("no key".to_string());
    let app = router_with(d.clone(), Ok(signer(&d, Ledger::Decisions)), no(), no());
    let post = |n, label: &str| call(&app, "POST", "/v1/decision", request(n, label));
    assert_eq!(post(1, "nl_query").await.0, StatusCode::OK);
    names(&d);
    let was = all(&d);
    let (s, text) = post(2, "x-a").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("`entropa-platinum word`"), "{text}");
    assert!(all(&d) == was);
    word(&d, "x-a");
    assert_eq!(post(2, "x-a").await.0, StatusCode::OK);
    // the server's answer to a verify is the one line it was
    let (s, text) = call(&app, "GET", "/v1/verify", String::new()).await;
    assert_eq!(
        (s, text.as_str()),
        (StatusCode::OK, "OK records=4 checkpoints=4")
    );
    sound(&d, 4);
}

#[test]
fn nm6_a_change_that_stopped_is_finished_by_the_command_that_the_refusal_names() {
    let d = node("nm6");
    assert_eq!(log(&d, 1, "nl_query").0, 0);
    let pubkey = signer(&d, Ledger::Decisions).pubkey_hex();
    let mut s = FileStore::open_to_switch(&d.join("ledger"), &pubkey).unwrap();
    s.switch_to_version_2().unwrap();
    drop(s);
    let was = all(&d);
    for label in ["nl_query", "chat"] {
        let (code, out, err) = log(&d, 2, label);
        assert_eq!(code, 1, "{out}");
        assert!(err.contains("`entropa-platinum names`"), "{err}");
        assert!(!err.contains("entropa-gate"), "{err}");
    }
    // what is there still verifies
    assert_eq!(run(&d, "verify", &[], "").0, 0);
    let (_, out, _) = run(&d, "names", &NAMES, "");
    assert!(
        out.contains("`entropa-platinum names`") && !out.contains("entropa-gate"),
        "{out}"
    );
    assert!(all(&d) == was);
    names(&d);
    assert_eq!(log(&d, 2, "chat").0, 0);
    sound(&d, 3);
}

#[test]
fn nm7_a_node_with_a_writer_lease_is_not_named_in_this_release() {
    let d = node("nm7");
    assert_eq!(log(&d, 1, "nl_query").0, 0);
    let dir = d.to_str().unwrap();
    let was = all(&d);
    let named = [&["names", dir], &NAMES[..], &[FOR_GOOD]].concat();
    let shown = [&["names", dir], &NAMES[..]].concat();
    let word = ["word", dir, "--list", "label", "--word", "x-a", "--forever"];
    let refused = |args: &[&str]| {
        let mut c = command(args);
        c.env("PLATINUM_LEASE_BUCKET", "a-bucket");
        let (code, out, err) = run_with(c, "");
        assert_eq!((code, out.as_str()), (1, ""), "{args:?}");
        assert!(err.contains("PLATINUM_LEASE_BUCKET"), "{err}");
    };
    refused(&named);
    refused(&shown);
    assert!(all(&d) == was);
    // empty is not set, as for the server
    let mut c = command(&named);
    c.env("PLATINUM_LEASE_BUCKET", " ");
    assert_eq!(run_with(c, "").0, 0);
    let was = all(&d);
    refused(&word);
    assert!(all(&d) == was);
}

#[test]
fn nm8_the_two_other_ledgers_go_on_as_they_were_also_under_one_shared_key() {
    const EVIDENCE: &str = r#"{"kind":"evidence.pipeline_run","label":"silver","decision":"allow","reason":"check_passed","control":"hipaa_164_312_c1","total":3,"passed":3,"flagged":0,"detail":"d","run_id":"r"}"#;
    for shared in [false, true] {
        let d = node(if shared { "nm8-shared" } else { "nm8" });
        if shared {
            std::fs::rename(d.join("decisions.key"), d.join("platinum.key")).unwrap();
            std::fs::rename(d.join("evidence.key"), d.join("evidence.key.away")).unwrap();
        }
        let evidence = || run(&d, "log-evidence", &[], EVIDENCE);
        let (code, _, err) = evidence();
        assert_eq!(code, 0, "{err}");
        names(&d);
        assert_eq!(log(&d, 1, "chat").0, 0);
        assert_eq!(evidence().0, 0);
        let (code, out, _) = run(&d, "verify-evidence", &[], "");
        assert_eq!(code, 0);
        assert_eq!(out, "OK records=2 checkpoints=2\nUnpinned (no key given)\n");
        assert_eq!(versions(&d, "evidence-ledger"), [false, false]);
        sound(&d, 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nm9_a_served_node_is_named_beside_requests_without_a_pause() {
    let d = node("nm9");
    let no = || Err("no key".to_string());
    let app = router_with(d.clone(), Ok(signer(&d, Ledger::Decisions)), no(), no());
    let stop = Arc::new(AtomicU64::new(0));
    // what the server has written, and whether it pauses
    let (count, rest) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (a, s, c, q) = (app.clone(), stop.clone(), count.clone(), rest.clone());
    let writer = tokio::spawn(async move {
        let mut written = 0;
        let mut n = 0;
        while s.load(Ordering::SeqCst) == 0 {
            if q.load(Ordering::SeqCst) == 1 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            }
            n += 1;
            // refused only when the other program holds the lock for too long; nothing is written then
            match call(&a, "POST", "/v1/decision", request(n, "nl_query")).await {
                (StatusCode::OK, _) => written += 1,
                (s, t) => assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{t}"),
            }
            c.store(written as u64, Ordering::SeqCst);
        }
        written
    });
    let dir = d.clone();
    let owned = tokio::task::spawn_blocking(move || {
        while count.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // The command, too, is refused while the server writes at that moment. After 50 times the server pauses until it is through: this
        // test shows that a node is named rightly beside writes, and not that a command always finds a moment for itself.
        let again = |cmd: &str, more: &[&str]| {
            for n in 0..400 {
                if n == 50 {
                    rest.store(1, Ordering::SeqCst);
                }
                let (code, out, err) = run(&dir, cmd, more, "");
                if code == 0 {
                    rest.store(0, Ordering::SeqCst);
                    return;
                }
                assert!(err.contains("open elsewhere"), "{out}{err}");
            }
            panic!("never got the lock");
        };
        again("names", &[&NAMES[..], &[FOR_GOOD]].concat());
        for w in ["x-a", "x-b", "x-c"] {
            again("word", &["--list", "label", "--word", w, "--forever"]);
        }
    })
    .await;
    stop.store(1, Ordering::SeqCst);
    let written: usize = writer.await.unwrap();
    owned.unwrap();
    assert!(written > 0);
    sound(&d, written + 4);
    let v = versions(&d, "ledger");
    assert!(v.iter().any(|v| *v), "{v:?}");
}

#[test]
fn nm10_a_process_that_stays_sees_every_record_of_two_others() {
    let d = node("nm10");
    let k = signer(&d, Ledger::Decisions);
    let mine = |n: u64, label: &str| log_with(&d, &*k, &request(n, label));
    mine(0, "nl_query").unwrap();
    names(&d);
    let mut records = 2;
    for n in 1..=20 {
        let w = format!("x-w{n}");
        let e = mine(n, &w).unwrap_err();
        assert!(e.contains("`entropa-platinum word`"), "{e}");
        word(&d, &w);
        mine(n, &w).unwrap();
        assert_eq!(log(&d, 1000 + n, &w).0, 0);
        mine(2000 + n, "chat").unwrap();
        records += 4;
    }
    sound(&d, records);
}

#[derive(Default)]
struct OneObject(Mutex<Option<Vec<u8>>>, AtomicU64);
impl ObjectStore for OneObject {
    fn read(&self, _: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        let at = self.1.load(Ordering::SeqCst);
        Ok(self.0.lock().unwrap().clone().map(|b| (b, at)))
    }
    fn write_if(&self, _: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError> {
        let mut o = self.0.lock().unwrap();
        if o.as_ref().map_or(0, |_| self.1.load(Ordering::SeqCst)) != if_generation {
            return Err(StoreError::Precondition);
        }
        *o = Some(body.to_vec());
        Ok(self.1.fetch_add(1, Ordering::SeqCst) + 1)
    }
    fn delete_if(&self, _: &str, _: u64) -> Result<(), StoreError> {
        Err(StoreError::Precondition)
    }
}
struct HandClock(AtomicU64);
impl Clock for HandClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
/// Moves the clock past the end of the lease at one of its signatures, as a slow key in a cloud would.
struct SlowAt(SharedSigner, AtomicU64, u64, Arc<HandClock>);
impl CheckpointSigner for SlowAt {
    fn algorithm(&self) -> &'static str {
        self.0.algorithm()
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        if self.1.fetch_add(1, Ordering::SeqCst) + 1 == self.2 {
            self.3 .0.store(1_031, Ordering::SeqCst);
        }
        self.0.try_sign_hex(msg)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nm13_a_version_2_record_whose_lease_ran_out_at_a_signature_is_not_written() {
    for at in [1, 2, 3, 4] {
        let d = node(&format!("nm13-{at}"));
        names(&d);
        let clock = Arc::new(HandClock(AtomicU64::new(1_000)));
        let config = LeaseConfig {
            ttl: 30,
            margin: 10,
        };
        let store = Arc::new(OneObject::default());
        let lease = Arc::new(Lease::new(store, clock.clone(), "lease", "me", config));
        assert!(lease.try_acquire().unwrap());
        let slow = SlowAt(signer(&d, Ledger::Decisions), AtomicU64::new(0), at, clock);
        let no = || Err("no key".to_string());
        let app = router_with_lease(d.clone(), Ok(Arc::new(slow)), no(), no(), Some(lease));
        let mut was = all(&d);
        // the first two signatures are of the first request, which opens the ledger; the next two are of one by the quick writer
        for n in 0..2 {
            let (s, text) = call(&app, "POST", "/v1/decision", request(n, "chat")).await;
            if at <= 2 * (n + 1) {
                assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{text}");
                assert!(all(&d) == was, "{at}");
                break;
            }
            assert_eq!(s, StatusCode::OK, "{text}");
            was = all(&d);
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nm11_an_export_beside_other_programs_holds_what_its_verdict_counts() {
    let d = node("nm11");
    let no = || Err("no key".to_string());
    let app = router_with(d.clone(), Ok(signer(&d, Ledger::Decisions)), no(), no());
    assert_eq!(log(&d, 0, "nl_query").0, 0);
    let dir = d.clone();
    // it writes until 5 exports were judged beside it, however slow the machine is
    let judged = Arc::new(AtomicU64::new(0));
    let enough = judged.clone();
    let other = tokio::task::spawn_blocking(move || {
        names(&dir);
        let k = signer(&dir, Ledger::Decisions);
        let (mut n, start) = (1, std::time::Instant::now());
        while n < 150 || (enough.load(Ordering::SeqCst) < 5 && start.elapsed().as_secs() < 60) {
            log_with(&dir, &*k, &request(n, "chat")).unwrap();
            n += 1;
        }
        word(&dir, "x-a");
        n
    });
    while !other.is_finished() {
        let (s, text) = call(&app, "GET", "/v1/export", String::new()).await;
        assert_eq!(s, StatusCode::OK, "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let n = |k: &str| v[k].as_array().unwrap().len();
        let holds = format!(
            "OK records={} checkpoints={}",
            n("records"),
            n("checkpoints")
        );
        assert_eq!(v["verified"], holds.as_str());
        let (s, text) = call(&app, "GET", "/v1/verify", String::new()).await;
        assert_eq!(s, StatusCode::OK, "{text}");
        judged.fetch_add(1, Ordering::SeqCst);
    }
    let requests = other.await.unwrap();
    let judged = judged.load(Ordering::SeqCst);
    assert!(judged >= 5, "only {judged} exports in 60 seconds");
    // and the two of the settings
    sound(&d, usize::try_from(requests).unwrap() + 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nm12_a_fault_that_stays_is_answered_at_once_and_as_before() {
    let d = node("nm12");
    let no = || Err("no key".to_string());
    let app = router_with(d.clone(), Ok(signer(&d, Ledger::Decisions)), no(), no());
    names(&d);
    assert_eq!(log(&d, 1, "chat").0, 0);
    let p = d.join("ledger/checkpoints.log");
    let whole = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, whole.split_inclusive('\n').next().unwrap()).unwrap();
    let start = std::time::Instant::now();
    let (s, text) = call(&app, "GET", "/v1/verify", String::new()).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(
        text.contains("the last checkpoint does not cover every record"),
        "{text}"
    );
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

/// A program built with every feature, as one of the two test runs of scripts/check.sh builds it, holds the fault points on purpose:
/// there the switch must do what it says.
#[test]
fn nm14_a_program_as_it_is_built_does_not_know_the_switch_of_the_crash_tests() {
    let d = node("nm14");
    if entropa_nodecore::FAULTS_BUILT_IN {
        let mut c = command(&["log", d.to_str().unwrap()]);
        c.env("ENTROPA_FAULT", "sign-fails@1");
        let (code, out, err) = run_with(c, &request(1, "nl_query"));
        assert!(
            code != 0 && err.contains("a test's fault"),
            "{code} {out} {err}"
        );
        for f in ["records.log", "checkpoints.log"] {
            let text = std::fs::read(d.join("ledger").join(f)).unwrap_or_default();
            assert!(text.is_empty(), "{f} was written");
        }
        return;
    }
    for fault in ["sign-fails@1", "sign-waits@1", "after-record@1"] {
        let start = std::time::Instant::now();
        let mut c = command(&["log", d.to_str().unwrap()]);
        c.env("ENTROPA_FAULT", fault)
            .env("ENTROPA_FAULT_WAIT_MS", "20000");
        let (code, _, err) = run_with(c, &request(1, "nl_query"));
        assert!(
            code == 0 && start.elapsed().as_secs() < 20,
            "{fault}: {err}"
        );
    }
    sound(&d, 3);
}

/// A copy of a node's ledger without the two names that keep older programs out.
fn bare(d: &Path) {
    std::fs::remove_file(d.join("ledger/ledger.id")).unwrap();
    std::fs::rename(d.join("ledger/.lock"), d.join("lock.away")).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nm15_a_ledger_that_lost_its_header_is_called_that_by_every_command() {
    let d = node("nm15");
    names(&d);
    word(&d, "x-a");
    assert_eq!(log(&d, 1, "chat").0, 0);
    bare(&d);
    let files = || {
        ["records.log", "checkpoints.log"].map(|f| std::fs::read(d.join("ledger").join(f)).unwrap())
    };
    let was = files();
    let word = ["--list", "label", "--word", "x-b", "--forever"];
    for (code, out, err) in [
        log(&d, 2, "nl_query"),
        log(&d, 2, "chat"),
        log(&d, 2, "x-a"),
        run(&d, "word", &word, ""),
        run(
            &d,
            "names",
            &["--no-tenant", "--no-handle", "--synthetic", "yes", FOR_GOOD],
            "",
        ),
    ] {
        assert_eq!(code, 1, "{out}");
        assert!(
            err.contains("its header (ledger.id)") && err.contains("is gone"),
            "{err}"
        );
    }
    // the node is damaged: that is not the caller's fault
    let no = || Err("no key".to_string());
    let app = router_with(d.clone(), Ok(signer(&d, Ledger::Decisions)), no(), no());
    for label in ["nl_query", "x-a", "nonsense"] {
        let (s, text) = call(&app, "POST", "/v1/decision", request(3, label)).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{label}: {text}");
    }
    assert!(files() == was);
    // in a ledger of version 1 a wrong word stays the caller's
    let d = node("nm15-old");
    assert_eq!(log(&d, 1, "nl_query").0, 0);
    let app = router_with(d.clone(), Ok(signer(&d, Ledger::Decisions)), no(), no());
    let (s, _) = call(&app, "POST", "/v1/decision", request(3, "x-a")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[test]
fn nm16_two_programs_put_the_lock_folder_back_at_once_and_every_answer_counts() {
    let d = node("nm16");
    names(&d);
    let (lock, mut records) = (d.join("ledger/.lock"), 1);
    for round in 0..25 {
        std::fs::rename(&lock, d.join(format!("away{round}"))).unwrap();
        std::fs::write(&lock, "").unwrap();
        let answers = std::thread::scope(|s| {
            let two = [0, 1]
                .map(|k| (k, &d))
                .map(|(k, d)| s.spawn(move || log(d, 2 * round + k, "chat")));
            two.map(|t| t.join().unwrap())
        });
        for (code, out, err) in &answers {
            let busy = err.contains("open elsewhere");
            assert!(*code == 0 || busy, "round {round}: {out}{err}");
            records += usize::from(*code == 0);
        }
        assert!(
            answers.iter().any(|a| a.0 == 0),
            "round {round}: {answers:?}"
        );
        assert!(lock.is_dir(), "round {round}");
    }
    sound(&d, records);
}

// Unix only: builds a value from raw bytes
#[cfg(unix)]
#[test]
fn nm17_a_request_is_not_logged_by_a_command_beside_a_writer_lease() {
    use std::os::unix::ffi::OsStrExt;
    let d = node("nm17");
    let dir = d.to_str().unwrap();
    let mut records = 0;
    for named in [false, true] {
        if named {
            names(&d);
            records += 1;
        }
        let was = all(&d);
        for bucket in [&b"a-bucket"[..], b"a\xff"] {
            let mut c = command(&["log", dir]);
            c.env("PLATINUM_LEASE_BUCKET", std::ffi::OsStr::from_bytes(bucket));
            let (code, out, err) = run_with(c, &request(1, "nl_query"));
            assert_eq!((code, out.as_str()), (1, ""), "{err}");
            // the sentence of the two other commands
            let mut c = command(&["word", dir, "--list", "label", "--word", "x-a", "--forever"]);
            c.env("PLATINUM_LEASE_BUCKET", std::ffi::OsStr::from_bytes(bucket));
            let theirs = run_with(c, "").2;
            assert!(err.contains("PLATINUM_LEASE_BUCKET"), "{err}");
            assert!(!named || err == theirs, "{err}{theirs}");
            assert!(all(&d) == was);
        }
        // empty is not set, as for the server
        let mut c = command(&["log", dir]);
        c.env("PLATINUM_LEASE_BUCKET", " ");
        assert_eq!(run_with(c, &request(1, "nl_query")).0, 0);
        records += 1;
        sound(&d, records);
    }
}

#[test]
fn nm18_no_command_writes_into_a_ledger_beside_a_writer_lease() {
    const EVIDENCE: &str = r#"{"kind":"evidence.change","label":"deploy","decision":"info","reason":"check_passed","control":"hitrust_10_sdlc","total":1,"passed":1,"flagged":0,"detail":"d","run_id":"r"}"#;
    const COUNCIL: &str = r#"{"label":"council_session","actor":"scheduler-agent","decision":"info","reason":"none","subject":"s","session_id":"i"}"#;
    let d = node("nm18");
    run(&d, "keys-add", &["council"], "");
    let decision = request(1, "nl_query");
    let logs = [
        ("log", decision.as_str()),
        ("log-evidence", EVIDENCE),
        ("log-council", COUNCIL),
    ];
    for (cmd, body) in logs {
        let (code, _, err) = run(&d, cmd, &[], body);
        assert_eq!(code, 0, "{cmd}: {err}");
    }
    let was = all(&d);
    let beside = |cmd: &str, witnesses: &str, body: &str| {
        let mut c = command(&[cmd, d.to_str().unwrap()]);
        c.env("PLATINUM_LEASE_BUCKET", "a-bucket")
            .env("WITNESS_URLS", witnesses);
        run_with(c, body)
    };
    let mut said = std::collections::BTreeSet::new();
    let mut refused = |cmd: &str, witnesses: &str, body: &str| {
        let (code, out, err) = beside(cmd, witnesses, body);
        assert_eq!((code, out.as_str()), (1, ""), "{cmd}: {err}");
        assert!(err.contains("PLATINUM_LEASE_BUCKET"), "{cmd}: {err}");
        assert!(all(&d) == was, "{cmd}");
        said.insert(err);
    };
    for (cmd, body) in logs {
        refused(cmd, "", body);
    }
    // an export asks the witnesses that are named, and keeps their statements in the ledger's folder
    let exports = ["export-decisions", "export-evidence", "export-council"];
    for cmd in exports {
        refused(cmd, "http://127.0.0.1:9", "");
    }
    assert_eq!(said.len(), 1, "{said:?}");
    // what only reads goes on
    for cmd in exports
        .iter()
        .chain(&["verify", "verify-evidence", "verify-council"])
    {
        let (code, _, err) = beside(cmd, "", "");
        assert_eq!(code, 0, "{cmd}: {err}");
    }
    assert!(all(&d) == was);
}
