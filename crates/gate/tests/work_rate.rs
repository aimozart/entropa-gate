//! `rate_cap` of a token holds for `work record`: at most so many calls in any 60 seconds by the node's own clock, across processes. What an
//! event says of its time does not enter it. Test keys only; no network.
#![cfg(unix)] // Unix only: makes node keys, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_gate::work::{
    configure, outbox_pending, read_work, record_work, set_revocations, WorkError,
};
use entropa_ledger::Handle;
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const FILE: &str = "work-rate.json";

struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    issuer: Probe,
    now: u64,
}
impl Node {
    fn new() -> Node {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("node");
        entropa_gate::keys::init(&dir).unwrap();
        let issuer = Probe::spawn();
        let subjects = [("bob", Handle::BuilderAgent)];
        configure(&dir, &issuer.pubkey_hex(), "synthetic", &subjects).unwrap();
        // from before the clock that rc5 sets back
        set_revocations(&dir, &empty_revocations(&issuer, now - 2_000)).unwrap();
        Node {
            _t: t,
            dir,
            issuer,
            now,
        }
    }
    fn token(&self, id: u8, rate_cap: u64) -> Vec<u8> {
        let claims = Claims {
            token_id: format!("{id:032x}"),
            subject: "bob".into(),
            tier: Tier::T1,
            corpora: vec![],
            actions: vec!["record:finding".into()],
            spend_cap: 0,
            rate_cap,
            not_before: self.now - 3_600,
            expiry: self.now + 80_000,
            audience: "synthetic".into(),
            parent: None,
        };
        issue_a(&self.issuer, &claims).unwrap()
    }
    fn give(&self, token: &[u8], i: usize, now: u64) -> Result<u64, WorkError> {
        self.give_dated(token, i, now, now)
    }
    fn give_dated(&self, token: &[u8], i: usize, ts: u64, now: u64) -> Result<u64, WorkError> {
        record_work(&self.dir, token, &finding(i, ts), now).map(|r| r.index)
    }
    fn count(&self) -> usize {
        read_work(&self.dir).unwrap().len()
    }
}
fn finding(i: usize, ts: u64) -> String {
    format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low","ts":{ts}}}"#)
}
fn refused(r: Result<u64, WorkError>) {
    assert!(matches!(r, Err(WorkError::Refused("rate_cap"))), "{r:?}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc1_one_call_more_than_the_cap_in_sixty_seconds_is_refused_and_kept_nowhere() {
    let n = Node::new();
    let (three, other, none) = (n.token(1, 3), n.token(2, 1), n.token(3, 0));
    for i in 0..3 {
        assert_eq!(n.give(&three, i, n.now + i as u64).ok(), Some(i as u64));
    }
    for at in [2, 59] {
        refused(n.give(&three, 3, n.now + at));
    }
    assert_eq!((n.count(), outbox_pending(&n.dir)), (3, 0));
    // another token has a count of its own, and a cap of 0 allows none
    assert!(n.give(&other, 4, n.now + 2).is_ok());
    refused(n.give(&none, 5, n.now + 2));
    // the first call is 60 seconds old: one more, and then the second one still counts
    assert!(n.give(&three, 3, n.now + 60).is_ok());
    refused(n.give(&three, 6, n.now + 60));
    assert_eq!(n.count(), 5);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc2_of_many_processes_at_once_no_more_than_the_cap_record() {
    let n = Node::new();
    let token = n.dir.join("../token");
    std::fs::write(&token, n.token(1, 2)).unwrap();
    let calls: Vec<_> = (0..8)
        .map(|i| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
                .args(["work", "record", "--dir", n.dir.to_str().unwrap()])
                .args(["--token", token.to_str().unwrap()])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let _ = c
                .stdin
                .take()
                .unwrap()
                .write_all(finding(i, n.now).as_bytes());
            c
        })
        .collect();
    let mut over = 0;
    for c in calls {
        let o = c.wait_with_output().unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        if err.contains("refused: rate_cap") {
            assert_eq!(o.status.code(), Some(1));
            over += 1;
        }
    }
    assert_eq!(over, 6);
    // a call that was counted may wait in the outbox behind a busy ledger
    assert_eq!(n.count() + outbox_pending(&n.dir), 2);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc3_events_that_waited_were_counted_when_they_were_taken() {
    let n = Node::new();
    let (many, one) = (n.token(1, 5), n.token(2, 1));
    // the ledger cannot be written: a file stands where its folder belongs
    std::fs::write(n.dir.join("work"), "in the way").unwrap();
    for i in 0..5 {
        let r = n.give(&many, i, n.now);
        assert!(matches!(r, Err(WorkError::Queued)), "{r:?}");
    }
    std::fs::rename(n.dir.join("work"), n.dir.join("away")).unwrap();
    assert_eq!(n.give(&one, 5, n.now).ok(), Some(5));
    assert_eq!((n.count(), outbox_pending(&n.dir)), (6, 0));
    refused(n.give(&many, 6, n.now));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc4_the_time_an_event_states_does_not_help() {
    let n = Node::new();
    let token = n.token(1, 2);
    for i in 0..2 {
        let old = n.now - 1_000 * (1 + i as u64);
        assert!(n.give_dated(&token, i, old, n.now).is_ok());
    }
    refused(n.give_dated(&token, 2, n.now - 5_000, n.now));
    // nor does each event a later time than the one before, all more than a minute apart
    let later = n.token(3, 2);
    for (i, old) in [(10, 5_000), (11, 3_000)] {
        assert!(n.give_dated(&later, i, n.now - old, n.now).is_ok());
    }
    refused(n.give_dated(&later, 12, n.now - 1_000, n.now));
    // the same event again is a call too
    let again = n.token(2, 2);
    assert!(n.give_dated(&again, 7, n.now, n.now).is_ok());
    let r = n.give_dated(&again, 7, n.now, n.now);
    assert!(
        matches!(r, Err(WorkError::Refused("duplicate_event"))),
        "{r:?}"
    );
    refused(n.give_dated(&again, 8, n.now, n.now));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc5_a_clock_set_back_holds_a_caller_for_one_window_and_no_longer() {
    let n = Node::new();
    let token = n.token(1, 2);
    for i in 0..2 {
        assert!(n.give(&token, i, n.now).is_ok());
    }
    let back = n.now - 1_000;
    refused(n.give(&token, 2, back));
    refused(n.give(&token, 2, back + 59));
    assert!(n.give(&token, 2, back + 60).is_ok());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc6_a_count_that_cannot_be_read_refuses_and_is_not_taken_for_none() {
    let id = format!("{:032x}", 1);
    for what in [
        "cut",
        "a field more",
        "text",
        "a link",
        "writable by others",
        "a folder",
    ] {
        let n = Node::new();
        let token = n.token(1, 2);
        assert!(n.give(&token, 0, n.now).is_ok(), "{what}");
        let p = n.dir.join(FILE);
        assert!(p.is_file(), "no count is kept");
        let good = std::fs::read_to_string(&p).unwrap();
        assert!(good.contains(&id), "{good}");
        let away = n.dir.join("moved-away");
        match what {
            "cut" => std::fs::write(&p, &good[..good.len() - 2]).unwrap(),
            "a field more" => {
                std::fs::write(&p, good.replacen('{', "{\"more\":1,", 1)).unwrap();
            }
            "text" => std::fs::write(&p, "none").unwrap(),
            "a link" => {
                std::fs::rename(&p, n.dir.join("elsewhere")).unwrap();
                std::os::unix::fs::symlink(n.dir.join("elsewhere"), &p).unwrap();
            }
            "a folder" => {
                std::fs::rename(&p, n.dir.join("elsewhere")).unwrap();
                std::fs::create_dir(&p).unwrap();
            }
            _ => std::fs::set_permissions(&p, PermissionsExt::from_mode(0o666)).unwrap(),
        }
        let r = n.give(&token, 1, n.now);
        let Err(WorkError::Io(m)) = &r else {
            panic!("{what}: {r:?}")
        };
        assert!(
            m.contains(FILE) && m.contains("nothing was recorded"),
            "{what}: {m}"
        );
        assert_eq!((n.count(), outbox_pending(&n.dir)), (1, 0), "{what}");
        // a person moves it away: the count starts at zero, as at a new node
        std::fs::rename(&p, &away).unwrap();
        assert!(n.give(&token, 1, n.now).is_ok(), "{what}");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{what}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc7_the_count_is_never_written_through_a_link() {
    let n = Node::new();
    let token = n.token(1, 5);
    let other = n.dir.join("other-file");
    std::fs::write(&other, "kept").unwrap();
    std::os::unix::fs::symlink(&other, n.dir.join(".work-rate.json.new")).unwrap();
    let r = n.give(&token, 0, n.now);
    let Err(WorkError::Io(m)) = &r else {
        panic!("{r:?}")
    };
    assert!(
        m.contains(FILE) && m.contains("nothing was recorded"),
        "{m}"
    );
    assert_eq!(std::fs::read(&other).unwrap(), b"kept");
    // what a stop left there is a plain file, and is written over
    std::fs::rename(n.dir.join(".work-rate.json.new"), n.dir.join("away")).unwrap();
    std::fs::write(n.dir.join(".work-rate.json.new"), "half").unwrap();
    assert!(n.give(&token, 0, n.now).is_ok());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc8_a_node_folder_that_cannot_be_written_records_nothing_and_says_why() {
    // as after an update: the node has no count and no lock for it yet
    let n = Node::new();
    let token = n.token(1, 5);
    let mode = |m| std::fs::set_permissions(&n.dir, PermissionsExt::from_mode(m)).unwrap();
    std::fs::create_dir(n.dir.join("work")).unwrap();
    std::fs::create_dir(n.dir.join("outbox")).unwrap();
    mode(0o500);
    let r = n.give(&token, 0, n.now);
    mode(0o700);
    let Err(WorkError::Io(m)) = &r else {
        panic!("{r:?}")
    };
    assert!(m.contains(FILE) && m.contains("must be writable"), "{m}");
    assert!(!n.dir.join("work/records.log").exists());
    assert_eq!(outbox_pending(&n.dir), 0);
    assert!(n.give(&token, 0, n.now).is_ok());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc9_a_count_with_the_same_second_twice_is_refused_like_the_same_token_twice() {
    let id = format!("{:032x}", 1);
    for text in [
        format!(r#"{{"calls":{{"{id}":[[AT,3],[AT,1]]}},"v":1}}"#),
        format!(r#"{{"calls":{{"{id}":[[AT,3]],"{id}":[[AT,1]]}},"v":1}}"#),
    ] {
        let n = Node::new();
        let token = n.token(1, 3);
        let text = text.replace("AT", &n.now.to_string());
        std::fs::write(n.dir.join(FILE), &text).unwrap();
        std::fs::set_permissions(n.dir.join(FILE), PermissionsExt::from_mode(0o600)).unwrap();
        let r = n.give(&token, 0, n.now);
        let Err(WorkError::Io(m)) = &r else {
            panic!("{text}: {r:?}")
        };
        assert!(m.contains("cannot be read"), "{m}");
        assert_eq!((n.count(), outbox_pending(&n.dir)), (0, 0));
    }
}

/// A second name of another file stands where the new count is written: that file is left as it is.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc10_the_count_is_never_written_into_a_file_that_has_another_name_too() {
    let n = Node::new();
    let other = n.dir.join("other-file");
    std::fs::write(&other, "kept").unwrap();
    std::fs::hard_link(&other, n.dir.join(".work-rate.json.new")).unwrap();
    n.give(&n.token(1, 5), 0, n.now).unwrap();
    assert_eq!(std::fs::read(&other).unwrap(), b"kept");
    assert!(!n.dir.join(".work-rate.json.new").exists());
    let count = std::fs::read_to_string(n.dir.join(FILE)).unwrap();
    assert!(count.contains(&format!("{:032x}", 1)), "{count}");
}

/// Many programs at once: a call waits up to 5 seconds for the count, and after that nothing of it is kept.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rc11_a_call_waits_five_seconds_for_the_count_and_is_then_kept_nowhere() {
    for (held_for, taken) in [(3_500, true), (12_000, false)] {
        let n = Node::new();
        let lock = std::fs::File::create(n.dir.join(".work-rate.lock")).unwrap();
        lock.try_lock().unwrap();
        let start = std::time::Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(held_for));
            drop(lock);
        });
        let r = n.give(&n.token(1, 5), 0, n.now);
        assert_eq!(r.is_ok(), taken, "{held_for}: {r:?}");
        if let Err(e) = r {
            let WorkError::Io(m) = &e else {
                panic!("{e:?}")
            };
            assert!(m.contains("for 5 s") && m.contains("try again"), "{m}");
            let took = start.elapsed().as_millis();
            assert!((4_500..9_000).contains(&took), "{took}");
            assert_eq!((n.count(), outbox_pending(&n.dir)), (0, 0));
        }
    }
}
