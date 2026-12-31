//! `work record` given the same event again after a stop between its record and the checkpoint over it. Its caller had no answer, and
//! nothing vouches for the record, so the event is recorded now; "already recorded" means that a record under a checkpoint holds it.
//! Everything runs through the program. Test keys only; no network.
#![cfg(unix)] // Unix only: makes node keys, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_gate::work::{configure, outbox_pending, read_work, set_revocations, verify_work};
use entropa_ledger::Handle;
use entropa_tokens::{empty_revocations, issue_a, issue_revocations, Claims, Reason, Tier};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    token: PathBuf,
    now: u64,
    issuer: Probe,
}
impl Node {
    /// A node whose `bob` records findings; with the owner's names set, its ledgers hold version 2 records.
    fn new(version_2: bool) -> Node {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("node");
        entropa_gate::keys::init(&dir).unwrap();
        let issuer = Probe::spawn();
        let subjects = [("bob", Handle::BuilderAgent)];
        configure(&dir, &issuer.pubkey_hex(), "synthetic", &subjects).unwrap();
        set_revocations(&dir, &empty_revocations(&issuer, now)).unwrap();
        let claims = Claims {
            token_id: format!("{:032x}", 2),
            subject: "bob".into(),
            tier: Tier::T1,
            corpora: vec![],
            actions: vec!["record:finding".into()],
            spend_cap: 0,
            rate_cap: 120,
            not_before: now - 60,
            expiry: now + 86_400,
            audience: "synthetic".into(),
            parent: None,
        };
        let token = t.path().join("token");
        std::fs::write(&token, issue_a(&issuer, &claims).unwrap()).unwrap();
        let n = Node {
            _t: t,
            dir,
            token,
            now,
            issuer,
        };
        if version_2 {
            let more = ["--no-tenant", "--no-handle", "--synthetic", "yes"];
            let args = [&["names"], &more[..], &["--auditors-read-v2"]].concat();
            let (code, _, err) = answer(n.start(&args, ""));
            assert_eq!(code, 0, "{err}");
        }
        n
    }
    fn start(&self, args: &[&str], stdin: &str) -> Child {
        let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
            .args(args)
            .args(["--dir", self.dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
        c
    }
    /// Finding `i`, always with the same time, so that a second call gives the same event.
    fn give(&self, i: usize) -> Child {
        let ts = self.now;
        let request =
            format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low","ts":{ts}}}"#);
        let token = self.token.to_str().unwrap();
        self.start(&["work", "record", "--token", token], &request)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("work").join(name)
    }
    fn ids(&self) -> Vec<String> {
        let w = read_work(&self.dir).unwrap();
        w.into_iter().filter_map(|(_, m)| m.id).collect()
    }
}
/// `(exit code, stdout, stderr)`.
fn answer(c: Child) -> (i32, String, String) {
    let o = c.wait_with_output().unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (
        o.status.code().unwrap_or(-1),
        text(o.stdout),
        text(o.stderr),
    )
}
/// Takes the last line of a file away but for its first `keep` bytes.
fn cut_last_line(p: &Path, keep: usize) {
    let b = std::fs::read(p).unwrap();
    let before = b[..b.len() - 1].iter().rposition(|c| *c == b'\n');
    std::fs::write(p, &b[..before.map_or(0, |i| i + 1) + keep]).unwrap();
}
fn recorded(n: &Node, i: usize, what: &str) -> String {
    let (code, out, err) = answer(n.give(i));
    assert_eq!(code, 0, "{what}: {err}");
    assert!(out.contains("\"index\":"), "{what}: {out}");
    err
}
fn a_duplicate(n: &Node, i: usize, what: &str) {
    let files = || ["records.log", "checkpoints.log"].map(|f| std::fs::read(n.file(f)).unwrap());
    let before = files();
    let (code, _, err) = answer(n.give(i));
    assert_eq!(code, 1, "{what}: {err}");
    assert!(err.contains("duplicate_event"), "{what}: {err}");
    assert!(files() == before, "{what}: something was written");
}

#[test]
fn wa1_the_same_event_after_a_stop_is_recorded_and_after_that_a_duplicate() {
    for version_2 in [false, true] {
        for keep in [0, 60] {
            let what = format!("version 2: {version_2}, {keep} bytes of the checkpoint");
            let n = Node::new(version_2);
            recorded(&n, 1, &what);
            recorded(&n, 2, &what);
            a_duplicate(&n, 2, &what);
            cut_last_line(&n.file("checkpoints.log"), keep);
            // an event under a checkpoint is a duplicate also while another record waits
            a_duplicate_beside(&n, 1, &what);
            let err = recorded(&n, 2, &what);
            assert!(err.contains("set aside 1 record(s)"), "{what}: {err}");
            // it was sent again just now: nobody is told to do it once more
            assert!(!err.contains("again"), "{what}: {err}");
            a_duplicate(&n, 2, &what);
            recorded(&n, 3, &what);
            assert_eq!(n.ids(), ["f-1", "f-2", "f-3"], "{what}");
            verify_work(&n.dir).unwrap();
            assert_eq!(outbox_pending(&n.dir), 0, "{what}");
        }
    }
}
/// Refused as a duplicate; a cut checkpoint line may have been moved aside, the records stay.
fn a_duplicate_beside(n: &Node, i: usize, what: &str) {
    let before = std::fs::read(n.file("records.log")).unwrap();
    let (code, _, err) = answer(n.give(i));
    assert!(
        code == 1 && err.contains("duplicate_event"),
        "{what}: {err}"
    );
    assert_eq!(std::fs::read(n.file("records.log")).unwrap(), before);
}

#[test]
fn wa2_the_first_event_of_a_ledger_and_another_event_after_a_stop() {
    let n = Node::new(false);
    recorded(&n, 1, "the first");
    std::fs::rename(n.file("checkpoints.log"), n.dir.join("away")).unwrap();
    recorded(&n, 1, "the first again");
    // another event sets the waiting one aside, as before, and then that one is recorded when it is given again
    cut_last_line(&n.file("checkpoints.log"), 0);
    recorded(&n, 2, "another");
    assert_eq!(n.ids(), ["f-2"]);
    recorded(&n, 1, "the waiting one");
    assert_eq!(n.ids(), ["f-2", "f-1"]);
    verify_work(&n.dir).unwrap();
}

/// The program really killed, at once when its record is in the file or a little later, and given the same event again until it is
/// answered: every event is there once, and "duplicate" is said only of one that a checkpoint covers.
#[test]
fn wa3_a_killed_call_given_again_records_its_event_once() {
    let mut between = 0;
    let mut tries = 0;
    // on a quick machine all the kills may miss the moment between the two lines: then the same again on a new node
    while between == 0 && tries < 15 {
        tries += 1;
        let n = Node::new(tries % 2 == 0);
        recorded(&n, 0, "the first");
        for i in 1..=25 {
            let len = || std::fs::metadata(n.file("records.log")).unwrap().len();
            let was = len();
            let mut c = n.give(i);
            let end = Instant::now() + Duration::from_secs(20);
            while len() == was && Instant::now() < end {
                std::hint::spin_loop();
            }
            std::thread::sleep(Duration::from_micros(200 * (i as u64 % 4)));
            c.kill().unwrap();
            let (_, said, _) = answer(c);
            let text = std::fs::read(n.file("records.log")).unwrap();
            let waits = verify_work(&n.dir).is_err();
            between += usize::from(waits && text.ends_with(b"\n"));
            assert!(
                !(waits && said.contains("\"index\":")),
                "event {i}: acknowledged"
            );
            if waits {
                recorded(&n, i, "after a kill");
            }
            a_duplicate(&n, i, "after its answer");
        }
        let all: Vec<_> = (0..=25).map(|i| format!("f-{i}")).collect();
        assert_eq!(n.ids(), all);
        verify_work(&n.dir).unwrap();
    }
    println!("{between} kills between a record and its checkpoint, {tries} nodes");
    assert!(between > 0, "no kill between a record and its checkpoint");
}

/// A lone record without a checkpoint that does not even decode might hold anything: a call is an error, as before, and nothing changes.
#[test]
fn wa4_a_waiting_record_that_does_not_decode_stops_every_new_event() {
    let n = Node::new(false);
    recorded(&n, 1, "the first");
    let mut text = std::fs::read_to_string(n.file("records.log")).unwrap();
    text.push_str(&hex::encode(b"no record"));
    text.push('\n');
    std::fs::write(n.file("records.log"), &text).unwrap();
    let (code, _, err) = answer(n.give(2));
    assert!(code == 1 && err.contains("does not decode"), "{code} {err}");
    a_duplicate(&n, 1, "one that a checkpoint covers");
    assert_eq!(
        std::fs::read_to_string(n.file("records.log")).unwrap(),
        text
    );
}

/// Bytes that this call did not write never come under its checkpoint: a waiting line that says something else is set aside whole, and the
/// event is recorded as it was given.
#[test]
fn wa5_a_planted_record_that_differs_in_one_field_is_set_aside_and_the_true_event_is_recorded() {
    let n = Node::new(false);
    recorded(&n, 1, "the first");
    // the planted line is a genuine record of the same key, made on a copy of the node
    let copy = n.dir.with_file_name("copy");
    let cp = Command::new("cp").arg("-r").arg(&n.dir).arg(&copy).status();
    assert!(cp.unwrap().success());
    let ts = n.now;
    let request =
        format!(r#"{{"event":"finding","finding_id":"f-2","severity":"high","ts":{ts}}}"#);
    let made = Command::new("bash")
        .args([
            "-c",
            "exec \"$0\" work record --dir \"$1\" --token \"$2\" <<< \"$3\"",
        ])
        .arg(env!("CARGO_BIN_EXE_entropa-gate"))
        .args([copy.as_os_str(), n.token.as_os_str()])
        .arg(&request)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let all = std::fs::read_to_string(copy.join("work/records.log")).unwrap();
    let planted = all.split_inclusive('\n').next_back().unwrap();
    std::fs::write(n.file("records.log"), &all).unwrap();

    recorded(&n, 2, "the true one");
    let kept = std::fs::read_to_string(n.file("records.log.uncovered-1")).unwrap();
    assert_eq!(kept, planted);
    let now = std::fs::read_to_string(n.file("records.log")).unwrap();
    assert!(
        !now.contains(planted.trim_end()),
        "the planted line is in the ledger"
    );
    let w = read_work(&n.dir).unwrap();
    let severity = w.iter().map(|(_, m)| m.severity.map(|s| s.as_str()));
    assert_eq!(severity.collect::<Vec<_>>(), [Some("low"), Some("low")]);
    verify_work(&n.dir).unwrap();
}

/// The event given again is judged as of now: that its record was there already gives a revoked token nothing.
#[test]
fn wa6_a_token_revoked_between_the_stop_and_the_second_call_is_refused_and_nothing_changes() {
    let n = Node::new(false);
    recorded(&n, 1, "the first");
    recorded(&n, 2, "the second");
    cut_last_line(&n.file("checkpoints.log"), 0);
    let list = [(format!("{:032x}", 2), n.now, Reason::Compromise)];
    set_revocations(&n.dir, &issue_revocations(&n.issuer, n.now + 1, &list)).unwrap();
    let files = || ["records.log", "checkpoints.log"].map(|f| std::fs::read(n.file(f)).unwrap());
    let before = files();
    let (code, _, err) = answer(n.give(2));
    assert!(code == 1 && err.contains("revoked"), "{code} {err}");
    assert!(files() == before);
    assert!(!n.file("records.log.uncovered-1").exists());
}

/// Two programs give the same event at the same moment. The lock is held over the record and its checkpoint, so neither ever sees the
/// other's record without one. The one that comes second finds the event, or finds the ledger busy and puts its event into the outbox,
/// where the next replay finds it recorded.
#[test]
fn wa7_two_programs_with_the_same_event_at_once_record_it_once_and_set_nothing_aside() {
    let n = Node::new(false);
    recorded(&n, 0, "the first");
    let (mut duplicate, mut busy) = (0, 0);
    for i in 1..=30 {
        let first = n.give(i);
        // at once, and then a little later each time
        std::thread::sleep(Duration::from_millis(5 * (i as u64 - 1)));
        let said = [first, n.give(i)].map(answer);
        let ok = said.iter().filter(|(code, _, _)| *code == 0).count();
        assert_eq!(ok, 1, "event {i}: {said:?}");
        for (code, _, err) in &said {
            match code {
                0 => {}
                1 => {
                    assert!(err.contains("duplicate_event"), "event {i}: {err}");
                    duplicate += 1;
                }
                3 => busy += 1,
                _ => panic!("event {i}: {code} {err}"),
            }
        }
        let (code, out, err) = answer(n.start(&["work", "replay"], ""));
        assert!(
            code == 0 && out.contains("appended 0"),
            "event {i}: {out} {err}"
        );
        verify_work(&n.dir).unwrap();
    }
    println!("{duplicate} told that it is recorded, {busy} busy");
    let all: Vec<_> = (0..=30).map(|i| format!("f-{i}")).collect();
    assert_eq!(n.ids(), all);
    assert_eq!(outbox_pending(&n.dir), 0);
    let mut files = std::fs::read_dir(n.dir.join("work")).unwrap();
    let aside = files.any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .contains("uncovered")
    });
    assert!(!aside, "a record was set aside");
}

/// After "duplicate_event" the event is in the ledger under a checkpoint, on every way an event can take: given twice, waiting in the
/// outbox twice, and waiting there while it is given.
#[test]
fn wa8_whoever_is_told_duplicate_finds_the_event_under_a_checkpoint() {
    for stopped in [false, true] {
        let n = Node::new(false);
        recorded(&n, 1, "the first");
        // the lock held by hand: the events wait
        let held = std::fs::File::options()
            .write(true)
            .open(n.file(".lock"))
            .unwrap();
        held.try_lock().unwrap();
        for i in [2, 2, 3] {
            assert_eq!(answer(n.give(i)).0, 3, "queued");
        }
        held.unlock().unwrap();
        if stopped {
            // and the first of them was recorded by a program that stopped before the checkpoint
            let (code, out, _) = answer(n.start(&["work", "replay"], ""));
            assert!(code == 0 && out.contains("appended 2"), "{out}");
            let done = n.dir.join("outbox/done");
            for e in std::fs::read_dir(&done).unwrap() {
                let at = e.unwrap().path();
                std::fs::rename(&at, n.dir.join("outbox").join(at.file_name().unwrap())).unwrap();
            }
            cut_last_line(&n.file("checkpoints.log"), 0);
            cut_last_line(&n.file("checkpoints.log"), 0);
            cut_last_line(&n.file("records.log"), 0);
        }
        a_duplicate_after_the_replay(&n, 3);
        assert_eq!(n.ids(), ["f-1", "f-2", "f-3"], "stopped: {stopped}");
        assert_eq!(outbox_pending(&n.dir), 0);
        verify_work(&n.dir).unwrap();
        for i in 1..=3 {
            a_duplicate(&n, i, "all are recorded");
        }
    }
}
/// The call works off the outbox first, so its own event is recorded by then.
fn a_duplicate_after_the_replay(n: &Node, i: usize) {
    let (code, _, err) = answer(n.give(i));
    assert!(code == 1 && err.contains("duplicate_event"), "{code} {err}");
}

#[test]
fn wa9_stopped_three_times_the_fourth_call_records_it_and_every_stopped_record_is_kept() {
    let n = Node::new(false);
    recorded(&n, 1, "the first");
    let mut left = Vec::new();
    for round in 0..3 {
        recorded(&n, 2, &format!("round {round}"));
        cut_last_line(&n.file("checkpoints.log"), 60 * (round % 2));
        let text = std::fs::read_to_string(n.file("records.log")).unwrap();
        left.push(text.split_inclusive('\n').next_back().unwrap().to_string());
    }
    recorded(&n, 2, "the fourth");
    for (i, was) in left.iter().enumerate() {
        let f = n.file(&format!("records.log.uncovered-{}", i + 1));
        assert_eq!(&std::fs::read_to_string(f).unwrap(), was);
    }
    assert_eq!(n.ids(), ["f-1", "f-2"]);
    a_duplicate(&n, 2, "then");
}

/// What a person has to look at stays so when the event is one of those that wait: two records without a checkpoint, and a whole last
/// checkpoint with a damaged signature.
#[test]
fn wa10_two_waiting_records_and_a_damaged_checkpoint_are_left_for_a_person() {
    for damaged in [false, true] {
        let n = Node::new(false);
        for i in 1..=3 {
            recorded(&n, i, "before");
        }
        let p = n.file("checkpoints.log");
        if damaged {
            let text = std::fs::read_to_string(&p).unwrap();
            let at = text.rfind("\"signature\":\"").unwrap() + 20;
            let other = if &text[at..=at] == "0" { "1" } else { "0" };
            std::fs::write(&p, format!("{}{other}{}", &text[..at], &text[at + 1..])).unwrap();
        } else {
            cut_last_line(&p, 0);
            cut_last_line(&p, 0);
        }
        let files =
            || ["records.log", "checkpoints.log"].map(|f| std::fs::read(n.file(f)).unwrap());
        let before = files();
        for i in [2, 3, 4] {
            let (code, _, err) = answer(n.give(i));
            assert_ne!(code, 0, "damaged: {damaged}, event {i}: {err}");
            assert!(!err.contains("duplicate_event"), "{err}");
            assert!(files() == before, "damaged: {damaged}, event {i}");
        }
        assert!(!n.file("records.log.uncovered-1").exists());
    }
}

/// The same content with another time is another event: the caller says so by the time.
#[test]
fn wa11_the_same_content_at_another_time_is_a_new_event() {
    let mut n = Node::new(false);
    recorded(&n, 1, "the first");
    n.now += 1;
    recorded(&n, 1, "a second later");
    assert_eq!(n.ids(), ["f-1", "f-1"]);
}

/// What a cut last line of either file is moved to is said, also by a call that is then refused as a duplicate, and by `record`.
#[test]
fn wa12_a_cut_line_that_is_moved_aside_is_said() {
    for version_2 in [false, true] {
        for file in ["records.log", "checkpoints.log"] {
            for again in [false, true] {
                let what = format!("version 2: {version_2}, {file}, a duplicate: {again}");
                let n = Node::new(version_2);
                recorded(&n, 1, &what);
                recorded(&n, 2, &what);
                let whole = std::fs::read(n.file(file)).unwrap();
                let half = [&whole[..], b"7265"].concat();
                std::fs::write(n.file(file), half).unwrap();
                let (code, _, err) = answer(n.give(if again { 1 } else { 3 }));
                assert_eq!(code, i32::from(again), "{what}: {err}");
                assert_eq!(err.contains("duplicate_event"), again, "{what}: {err}");
                let side = format!("{file}.partial-1");
                assert_eq!(std::fs::read(n.file(&side)).unwrap(), b"7265", "{what}");
                let said = format!(
                    "ledger: dropped a partial last line of {file} (4 bytes, cut off by a crash or a full disk), saved to {side}"
                );
                let lines = err.lines().filter(|l| *l == said).count();
                assert_eq!(lines, 1, "{what}: {err}");
                // and once only
                let (_, _, err) = answer(n.give(4));
                assert!(!err.contains("partial"), "{what}: {err}");
            }
        }
        let n = Node::new(version_2);
        let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question","output":"SELECT 1","run_id":"run-1","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":4,"cost_micro_usd":9,"ts":1700000000}"#;
        let one = || answer(n.start(&["record"], decision));
        assert_eq!(one().0, 0);
        let p = n.dir.join("ledger/checkpoints.log");
        std::fs::write(&p, [&std::fs::read(&p).unwrap()[..], b"{\"r"].concat()).unwrap();
        let (code, _, err) = one();
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("saved to checkpoints.log.partial-1"), "{err}");
    }
}
