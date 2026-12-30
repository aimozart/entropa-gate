//! Decision requests into a ledger of either version: the version is looked at for every request, and the quick writer kept between them
//! writes what a full reading of the ledger would write. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod scratch;
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
use entropa_core::{CheckpointSigner, Probe, SignError};
use entropa_ledger::*;
use entropa_nodecore::{append_decision, decision_v2, verify_ledger, LedgerV2, NodeError, Receipt};
use scratch::Scratch;
use std::cell::Cell;
use std::path::Path;
use std::time::Instant;

fn key() -> Probe {
    Probe::from_signing_key_hex(&"3f".repeat(32)).unwrap()
}
fn decisions(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
fn dir(tag: &str) -> Scratch {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    Scratch::new(&format!("nodecore-decisions-{tag}-{of_this_run}"))
}
fn request(n: u64, label: &str) -> String {
    format!(
        r#"{{"label":"{label}","decision":"allow","reason":"none","input":"q{n}","output":"a","run_id":"r{n}","provider":"vertex","model_id":"m-1","input_tokens":{n},"output_tokens":1,"cost_micro_usd":1,"ts":{}}}"#,
        v2::TS + n
    )
}
const V1: &str = "nl_query";
fn log(d: &Path, n: u64, label: &str) -> Result<Receipt, NodeError> {
    append_decision(d, "l", &key(), &request(n, label), decisions)
}
fn names(tenant: &str) -> BodyV2 {
    BodyV2::Names(OwnerNames {
        ledger: LedgerKind::Decisions,
        tenant: Some(tenant.into()),
        handle: None,
        synthetic: false,
        tenant_text: None,
        handle_text: None,
    })
}
fn word(w: &str) -> BodyV2 {
    BodyV2::Word(OwnerWord {
        list: WordList::Label,
        word: w.into(),
        text: None,
    })
}
/// What another process does: it opens the ledger, writes one owner's record and goes.
fn owner(d: &Path, body: BodyV2) {
    let pubkey = key().pubkey_hex();
    let mut l = LedgerV2::open_to_switch(&d.join("l"), decisions, &pubkey).unwrap();
    l.append(&key(), v2::TS, body).unwrap();
}
fn verified(d: &Path) -> String {
    verify_ledger(d, "l", decisions, &key().pubkey_hex()).unwrap()
}
fn files(d: &Path) -> [Vec<u8>; 2] {
    ["records.log", "checkpoints.log"].map(|f| std::fs::read(d.join("l").join(f)).unwrap())
}
fn event(d: &Path, i: usize) -> AnyEvent {
    let s = FileStore::open_read_only(&d.join("l")).unwrap();
    let (text, _) = entropa_core::transparency_log::decode_record(&s.record(i).unwrap()).unwrap();
    decode_any(&text).unwrap()
}
fn is_v2(d: &Path, i: usize) -> bool {
    matches!(event(d, i), AnyEvent::V2(_))
}

#[test]
fn d1_the_ledger_says_which_version_a_request_becomes_also_when_it_changes_between_two() {
    let d = dir("d1");
    assert_eq!(log(&d, 0, V1).unwrap().index, 0);
    assert_eq!(log(&d, 1, V1).unwrap().index, 1);
    owner(&d, names("acme"));
    let r = log(&d, 2, V1).unwrap();
    assert_eq!((r.index, r.size), (3, 4));
    assert_eq!(log(&d, 3, "chat").unwrap().index, 4);
    // an own word, first unknown and then defined by another process, and other names
    let e = log(&d, 4, "x-loan").unwrap_err();
    assert!(
        matches!(&e, NodeError::Invalid(m) if m.contains("no record before it defines")),
        "{e:?}"
    );
    owner(&d, word("x-loan"));
    assert_eq!(log(&d, 4, "x-loan").unwrap().index, 6);
    owner(&d, names("other"));
    assert_eq!(log(&d, 5, "x-loan").unwrap().index, 8);
    let versions: Vec<bool> = (0..9).map(|i| is_v2(&d, i)).collect();
    assert_eq!(
        versions,
        [false, false, true, true, true, true, true, true, true]
    );
    let AnyEvent::V2(last) = event(&d, 8) else {
        panic!("version 2")
    };
    let BodyV2::Decision(last) = last.body else {
        panic!("a decision")
    };
    assert_eq!(last.whose.tenant.as_deref(), Some("other"));
    assert_eq!(last.subject_hash, log(&d, 5, "chat").unwrap().subject_hash);
    assert_eq!(verified(&d), "OK records=10 checkpoints=10");
}

#[test]
fn d2_the_quick_writer_writes_byte_for_byte_what_a_full_reading_each_time_writes() {
    let (quick, full) = (dir("d2-quick"), dir("d2-full"));
    let pubkey = key().pubkey_hex();
    let mut dice = 7u64;
    for d in [&quick, &full] {
        log(d, 0, V1).unwrap();
        owner(d, names("acme"));
    }
    let mut words = 0;
    for n in 1..60 {
        dice = dice
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        match (dice >> 33) % 8 {
            0 => {
                words += 1;
                for d in [&quick, &full] {
                    owner(d, word(&format!("x-w{words}")));
                }
            }
            1 => {
                for d in [&quick, &full] {
                    owner(d, names(&format!("t{n}")));
                }
            }
            2 => {
                // refused, by both the same, and nothing of it stays
                let label = format!("x-w{}", words + 1);
                assert!(log(&quick, n, &label).is_err());
            }
            _ => {
                let label = match words {
                    0 => "chat".to_string(),
                    w => format!("x-w{}", dice % w + 1),
                };
                log(&quick, n, &label).unwrap();
                let mut l = LedgerV2::open(&full.join("l"), decisions, &pubkey).unwrap();
                let whose = l.names().unwrap().whose();
                let (body, ts) = decision_v2(&request(n, &label), &whose).unwrap();
                l.append(&key(), ts, body).unwrap();
            }
        }
        assert!(files(&quick) == files(&full), "after {n}");
    }
    assert_eq!(verified(&quick), verified(&full));
}

/// Signs `good` times and then fails.
struct FailsAfter(Probe, Cell<usize>);
impl CheckpointSigner for FailsAfter {
    fn algorithm(&self) -> &'static str {
        "ML-DSA-65"
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        let Some(left) = self.1.get().checked_sub(1) else {
            return Err(SignError::Backend("no answer".into()));
        };
        self.1.set(left);
        Ok(self.0.sign_hex(msg))
    }
}

#[test]
fn d3_a_signature_that_fails_leaves_nothing_and_the_next_request_goes_in() {
    let d = dir("d3");
    owner(&d, names("acme"));
    for n in 0..4 {
        let was = files(&d);
        for good in [0, 1] {
            let k = FailsAfter(key(), good.into());
            let e = append_decision(&d, "l", &k, &request(n, "chat"), decisions).unwrap_err();
            assert!(e.to_string().contains("no answer"), "{e}");
            assert!(files(&d) == was, "{n}, {good} good");
        }
        assert_eq!(log(&d, n, "chat").unwrap().index, n + 1);
    }
    assert_eq!(verified(&d), "OK records=5 checkpoints=5");
}

#[test]
fn d4_a_ledger_whose_change_stopped_before_its_names_takes_nothing() {
    let d = dir("d4");
    log(&d, 0, V1).unwrap();
    let was = files(&d);
    let mut s = FileStore::open_to_switch(&d.join("l"), &key().pubkey_hex()).unwrap();
    s.switch_to_version_2().unwrap();
    drop(s);
    for label in [V1, "chat", "x-a"] {
        let e = log(&d, 1, label).unwrap_err();
        assert!(
            matches!(&e, NodeError::Verify(m) if m.contains("finishes it")),
            "{e:?}"
        );
    }
    assert!(files(&d) == was);
    owner(&d, names("acme"));
    assert_eq!(log(&d, 1, "chat").unwrap().index, 2);
}

#[test]
fn d5_what_a_stopped_writer_left_is_set_aside_once_and_said_to_the_request_that_does_it() {
    let d = dir("d5");
    owner(&d, names("acme"));
    let left = v2::record(
        &key(),
        &v2::decision(&key(), 9, Some("acme"), false, "chat"),
    );
    v2::write(&d.join("l"), &[left], &[]);
    let was = files(&d);
    // a request that is refused gets no receipt that could say it, so it leaves the record there
    assert!(log(&d, 1, "x-a").is_err());
    assert!(files(&d) == was);
    // nor does one whose signatures fail
    for good in [0, 1] {
        let k = FailsAfter(key(), good.into());
        assert!(append_decision(&d, "l", &k, &request(1, "chat"), decisions).is_err());
        assert!(files(&d) == was, "{good} good");
    }
    let r = log(&d, 1, "chat").unwrap();
    assert_eq!((r.index, r.set_aside.len()), (1, 1));
    assert_eq!(log(&d, 2, "chat").unwrap().set_aside.len(), 0);
    assert_eq!(verified(&d), "OK records=3 checkpoints=3");
}

#[test]
fn d6_a_change_made_beside_the_quick_writer_is_seen_at_the_next_request() {
    // the last line changed in place, a line cut off, another ledger put there
    for what in ["changed", "cut", "header"] {
        let d = dir(&format!("d6-{what}"));
        owner(&d, names("acme"));
        for n in 0..3 {
            log(&d, n, "chat").unwrap();
        }
        let at = d.join("l").join("records.log");
        let mut text = std::fs::read(&at).unwrap();
        match what {
            "changed" => {
                let i = text.len() - 40;
                text[i] = if text[i] == b'0' { b'1' } else { b'0' };
                std::fs::write(&at, text).unwrap();
            }
            "cut" => {
                let end = text[..text.len() - 1]
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .unwrap();
                std::fs::write(&at, &text[..=end]).unwrap();
            }
            _ => std::fs::write(d.join("l").join("ledger.id"), "{}").unwrap(),
        }
        let was = files(&d);
        assert!(log(&d, 4, "chat").is_err(), "{what}");
        assert!(files(&d) == was, "{what}");
    }
}

#[test]
fn d7_requests_of_many_threads_beside_the_change_all_go_in_once() {
    let d = dir("d7");
    log(&d, 0, V1).unwrap();
    std::thread::scope(|s| {
        for t in 0..4u64 {
            let d = &d;
            s.spawn(move || {
                for n in 0..15 {
                    // the lock may be with the other process for a moment: that is said, and nothing is written
                    let id = 100 * (t + 1) + n;
                    let start = Instant::now();
                    while let Err(e) = log(d, id, V1) {
                        assert!(format!("{e:?}").contains("open elsewhere"), "{e:?}");
                        assert!(start.elapsed().as_secs() < 60, "{e:?}");
                        std::thread::yield_now();
                    }
                }
            });
        }
        s.spawn(|| {
            let pubkey = key().pubkey_hex();
            let say = |body: BodyV2| loop {
                match LedgerV2::open_to_switch(&d.join("l"), decisions, &pubkey) {
                    Ok(mut l) => break l.append(&key(), v2::TS, body).unwrap(),
                    Err(e) => assert!(format!("{e:?}").contains("open elsewhere"), "{e:?}"),
                }
            };
            say(names("acme"));
            say(word("x-a"));
            say(names("other"));
        });
    });
    let records = 1 + 4 * 15 + 3;
    assert_eq!(
        verified(&d),
        format!("OK records={records} checkpoints={records}")
    );
    let mut seen = std::collections::BTreeSet::new();
    let first_2 = (0..records).find(|i| is_v2(&d, *i)).unwrap();
    for i in 0..records {
        assert_eq!(is_v2(&d, i), i >= first_2, "{i}");
        let hash = match event(&d, i) {
            AnyEvent::V1(e) => e.fields.subject_hash.clone(),
            AnyEvent::V2(e) => match e.body {
                BodyV2::Decision(d) => d.subject_hash,
                _ => continue,
            },
        };
        assert!(seen.insert(hash), "{i} stands twice");
    }
    assert_eq!(seen.len(), records - 3);
}

#[test]
fn d8_the_last_appends_of_a_long_ledger_of_version_2_cost_no_more_than_twice_the_first() {
    let (d, w) = (dir("d8"), 100);
    owner(&d, names("acme"));
    let mut times = Vec::new();
    for n in 0..600 {
        let t = Instant::now();
        log(&d, n, "chat").unwrap();
        times.push(t.elapsed().as_secs_f64());
    }
    let (first, last): (f64, f64) = (times[1..=w].iter().sum(), times[600 - w..].iter().sum());
    assert!(
        last <= 2.0 * first,
        "the first {w} took {first:.3} s, the last {w} {last:.3} s"
    );
}

#[test]
fn d9_a_text_that_is_no_request_is_refused_before_the_ledger_is_looked_at() {
    let d = dir("d9");
    for bad in ["", "{}", "[1]", r#"{"label":"chat","label":"chat"}"#] {
        let r = append_decision(&d, "l", &key(), bad, decisions);
        assert!(matches!(r, Err(NodeError::Invalid(_))), "{bad}");
    }
    assert!(!d.join("l").exists());
}

// Unix only: a file that the user may not write
#[cfg(unix)]
#[test]
fn d10_after_a_write_that_failed_the_next_request_reads_the_ledger_anew() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("d10");
    owner(&d, names("acme"));
    log(&d, 0, "chat").unwrap();
    let may = |file: &str, mode| {
        let p = d.join("l").join(file);
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    may("checkpoints.log", 0o400);
    if std::fs::OpenOptions::new()
        .append(true)
        .open(d.join("l/checkpoints.log"))
        .is_ok()
    {
        // this user may write everywhere: nothing can be shown here
        may("checkpoints.log", 0o600);
        return;
    }
    let e = log(&d, 1, "chat").unwrap_err();
    assert!(matches!(e, NodeError::Store(..)), "{e:?}");
    may("checkpoints.log", 0o600);
    // the record that got no checkpoint is set aside, and the request that is made again stands once
    let r = log(&d, 1, "chat").unwrap();
    assert_eq!((r.index, r.set_aside.len()), (2, 1));
    assert_eq!(verified(&d), "OK records=3 checkpoints=3");
}

#[test]
fn d11_the_quick_writer_of_one_key_does_not_serve_another() {
    let d = dir("d11");
    owner(&d, names("acme"));
    log(&d, 0, "chat").unwrap();
    let was = files(&d);
    let other = Probe::from_signing_key_hex(&"41".repeat(32)).unwrap();
    let r = append_decision(&d, "l", &other, &request(1, "chat"), decisions);
    // said by the full opening, before anything is signed
    assert!(matches!(r, Err(NodeError::Verify(_))), "{r:?}");
    assert!(files(&d) == was);
    assert_eq!(log(&d, 1, "chat").unwrap().index, 2);
}

#[test]
fn d12_an_older_line_changed_in_place_with_its_time_put_back_is_found_by_the_full_check() {
    use std::io::{Seek, SeekFrom, Write};
    let d = dir("d12");
    owner(&d, names("acme"));
    log(&d, 0, "chat").unwrap();
    log(&d, 1, "chat").unwrap();
    let p = d.join("l").join("records.log");
    let time = std::fs::metadata(&p).unwrap().modified().unwrap();
    let old = std::fs::read(&p).unwrap()[10];
    let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.seek(SeekFrom::Start(10)).unwrap();
    f.write_all(if old == b'0' { b"1" } else { b"0" }).unwrap();
    f.set_modified(time).unwrap();
    drop(f);
    let every = u64::from(entropa_nodecore::FULL_CHECK_EVERY);
    let first_refused = (2..every + 10).find(|n| log(&d, *n, "chat").is_err());
    // the first full reading was the one of request 0
    assert_eq!(first_refused, Some(every));
}

#[test]
fn d13_the_quick_writer_of_version_2_does_not_serve_a_call_that_writes_version_1() {
    let d = dir("d13");
    owner(&d, names("acme"));
    log(&d, 0, "chat").unwrap();
    let was = files(&d);
    let k = key();
    let fields = entropa_nodecore::decision_fields(&request(1, V1), &k.pubkey_hex()).unwrap();
    for _ in 0..2 {
        let r = entropa_nodecore::append_of(&d, "l", &k, &fields, decisions);
        assert!(
            matches!(&r, Err(NodeError::Verify(m)) if m == HOLDS_VERSION_2),
            "{r:?}"
        );
    }
    assert!(files(&d) == was);
    assert_eq!(log(&d, 1, "chat").unwrap().index, 2);
}

/// Programs of version 0.2.0 that read no header are kept out by the folder in the place of the lock file, and by nothing else.
#[test]
fn d14_a_copy_that_lost_the_lock_folder_gets_it_back_before_the_next_decision() {
    for warm in [false, true] {
        // a plain file; and what a program killed in the middle of the change leaves beside it, or in its place
        for (file, beside) in [
            (true, None),
            (true, Some("folder")),
            (false, Some("folder")),
        ] {
            let d = dir("d14");
            owner(&d, names("acme"));
            if warm {
                log(&d, 0, "chat").unwrap();
            }
            let (lock, swap) = (d.join("l/.lock"), d.join("l/.lock.swap"));
            std::fs::rename(&lock, d.join("away")).unwrap();
            if file {
                std::fs::write(&lock, "").unwrap();
            }
            if beside.is_some() {
                std::fs::create_dir(&swap).unwrap();
            }
            log(&d, 1, "chat").unwrap();
            assert!(lock.is_dir(), "warm {warm}, file {file}, {beside:?}");
            assert!(!file || !swap.exists());
            log(&d, 2, "chat").unwrap();
            let n = 3 + usize::from(warm);
            assert_eq!(verified(&d), format!("OK records={n} checkpoints={n}"));
        }
    }
}

#[test]
fn d15_where_the_lock_folder_cannot_be_put_back_nothing_is_written() {
    for warm in [false, true] {
        let d = dir("d15");
        owner(&d, names("acme"));
        if warm {
            log(&d, 0, "chat").unwrap();
        }
        let (lock, swap) = (d.join("l/.lock"), d.join("l/.lock.swap"));
        std::fs::rename(&lock, d.join("away")).unwrap();
        std::fs::write(&lock, "").unwrap();
        std::fs::write(&swap, "somebody's text").unwrap();
        let was = files(&d);
        for n in 1..3 {
            let e = log(&d, n, "chat").unwrap_err().to_string();
            assert!(e.contains(".lock.swap"), "{e}");
        }
        assert!(files(&d) == was);
        assert_eq!(std::fs::read(&swap).unwrap(), b"somebody's text");
        // looked at and moved away
        std::fs::rename(&swap, d.join("theirs")).unwrap();
        log(&d, 3, "chat").unwrap();
        assert!(lock.is_dir());
        let n = 2 + usize::from(warm);
        assert_eq!(verified(&d), format!("OK records={n} checkpoints={n}"));
    }
}
