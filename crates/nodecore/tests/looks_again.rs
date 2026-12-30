//! A record is written before the checkpoint over it, so a verify beside a writer can meet one whose checkpoint is on its way. It
//! then looks again while the files change, a bounded number of times; what stays is refused as before. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::Kind;
use entropa_nodecore::{append_v2, decision_fields, open_verified, verify_ledger};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

const NOT_COVERED: &str = "the last checkpoint does not cover every record";

fn probe() -> Probe {
    Probe::from_signing_key_hex(&"0e".repeat(32)).unwrap()
}
/// A new node directory with a ledger of `n` records, a checkpoint after each; and the ledger's own folder.
fn ledger(tag: &str, n: u64) -> (PathBuf, PathBuf) {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("looks-{tag}-{of_this_run}"));
    std::fs::create_dir_all(&d).unwrap();
    for i in 0..n {
        let r = format!(
            r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic {i}","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":{}}}"#,
            1_800_000_000 + i
        );
        let fields = decision_fields(&r, &probe().pubkey_hex()).unwrap();
        append_v2(&d, "ledger", &probe(), &fields).unwrap();
    }
    let l = d.join("ledger");
    (d, l)
}
fn verify(d: &Path) -> Result<String, String> {
    let accept = |k| k == Kind::PlatinumDecision;
    verify_ledger(d, "ledger", accept, &probe().pubkey_hex()).map_err(|e| e.to_string())
}
fn lines(p: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(p).unwrap();
    text.split_inclusive('\n').map(str::to_string).collect()
}
fn add(p: &Path, line: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
    f.write_all(line.as_bytes()).unwrap();
}
/// Takes the ledger `l` back to where a writer has written a record and not yet its checkpoint, with one more record to come. What
/// is returned goes on as that writer does: the checkpoint, the next record, and a little later its checkpoint, `last` or the right one.
fn behind(l: &Path, last: Option<String>) -> impl FnOnce() {
    let (rec, cp) = (l.join("records.log"), l.join("checkpoints.log"));
    let (r, c) = (lines(&rec), lines(&cp));
    let n = r.len();
    std::fs::write(&rec, r[..n - 1].concat()).unwrap();
    std::fs::write(&cp, c[..n - 2].concat()).unwrap();
    move || {
        std::thread::sleep(Duration::from_millis(20));
        add(&cp, &c[n - 2]);
        add(&rec, &r[n - 1]);
        std::thread::sleep(Duration::from_millis(20));
        add(&cp, last.as_ref().unwrap_or(&c[n - 1]));
    }
}

#[test]
fn la1_a_checkpoint_that_is_on_its_way_is_waited_for() {
    let (d, l) = ledger("la1", 4);
    let whole = verify(&d).unwrap();
    assert_eq!(whole, "OK records=4 checkpoints=4");
    let goes_on = behind(&l, None);
    std::thread::scope(|s| {
        s.spawn(goes_on);
        assert_eq!(verify(&d).as_ref(), Ok(&whole));
    });
    // the store that comes with the verdict is the one it is about
    let goes_on = behind(&l, None);
    std::thread::scope(|s| {
        s.spawn(goes_on);
        let accept = |k| k == Kind::PlatinumDecision;
        let (line, store) = open_verified(&d, "ledger", accept, &probe().pubkey_hex()).unwrap();
        let store = store.unwrap();
        use entropa_ledger::LedgerStore;
        let (records, checkpoints) = (store.len(), store.any_checkpoints().len());
        assert_eq!(
            line,
            format!("OK records={records} checkpoints={checkpoints}")
        );
    });
}

#[test]
fn la2_a_ledger_left_with_a_record_without_a_checkpoint_is_refused_soon_and_not_touched() {
    let (d, l) = ledger("la2", 3);
    let c = lines(&l.join("checkpoints.log"));
    for left in [2, 1, 0] {
        std::fs::write(l.join("checkpoints.log"), c[..left].concat()).unwrap();
        let files = || {
            let mut v: Vec<_> = std::fs::read_dir(&l)
                .unwrap()
                .map(|e| e.unwrap().path())
                .map(|p| (p.clone(), std::fs::read(p).unwrap()))
                .collect();
            v.sort();
            v
        };
        let before = files();
        let start = Instant::now();
        let e = verify(&d).unwrap_err();
        assert!(e.contains(NOT_COVERED), "{left}: {e}");
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{left}: {:?}",
            start.elapsed()
        );
        assert_eq!(files(), before, "{left}");
    }
}

#[test]
fn la3_a_ledger_that_grows_and_never_gets_its_checkpoint_is_refused_all_the_same() {
    let (d, l) = ledger("la3", 2);
    let more = lines(&l.join("records.log"))[1].clone();
    add(&l.join("records.log"), &more);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !done.load(SeqCst) {
                add(&l.join("records.log"), &more);
                std::thread::sleep(Duration::from_millis(3));
            }
        });
        let start = Instant::now();
        let r = verify(&d);
        done.store(true, SeqCst);
        assert!(r.as_ref().is_err_and(|e| e.contains(NOT_COVERED)), "{r:?}");
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{:?}",
            start.elapsed()
        );
    });
}

#[test]
fn la4_the_checkpoint_that_comes_late_is_judged_like_any_other() {
    let (d, l) = ledger("la4", 4);
    let right = lines(&l.join("checkpoints.log"))[3].clone();
    // one character of its signature is another
    let at = right.find(r#""signature":""#).unwrap() + 40;
    let other = if right.as_bytes()[at] == b'0' {
        "1"
    } else {
        "0"
    };
    let wrong = format!("{}{other}{}", &right[..at], &right[at + 1..]);
    let goes_on = behind(&l, Some(wrong));
    std::thread::scope(|s| {
        s.spawn(goes_on);
        let r = verify(&d);
        assert!(r.is_err(), "{r:?}");
    });
    let e = verify(&d).unwrap_err();
    assert!(e.contains("checkpoint 3: signature does not verify"), "{e}");
}
