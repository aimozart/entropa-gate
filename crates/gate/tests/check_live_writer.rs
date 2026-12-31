//! `check` and `anchor export` that run while a writer appends must not call a sound ledger wrong: they can read the records before
//! an append and the checkpoints after it, or catch a line before its newline. Controls: a fault that STAYS is named with the same
//! verdict as before, a wrong line that arrives while the reader waits is judged like any other, and reading changes no file.
//! Keys are fixed synthetic test seeds (a repeated byte). Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use entropa_gate::{cli, node};
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
fn req(n: u32) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-{n}","provider":"vertex","model_id":"m","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_700_000_000 + n
    )
}
#[cfg(unix)]
fn ledger(root: &Path, n: u32) -> PathBuf {
    let d = root.join("node");
    std::fs::create_dir_all(d.join("ledger")).unwrap();
    let k = d.join("platinum.key");
    std::fs::write(&k, format!("{}\n", "07".repeat(32))).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    for i in 1..=n {
        node::record(&d, &req(i)).unwrap();
    }
    d
}
#[cfg(unix)]
fn run(args: &[&str]) -> (i32, String) {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run(&a, &mut std::io::empty(), &mut out, &mut err);
    let first = |b: &[u8]| {
        String::from_utf8_lossy(b)
            .lines()
            .next()
            .unwrap_or("")
            .to_string()
    };
    (code, first(if out.is_empty() { &err } else { &out }))
}
#[cfg(unix)]
fn check(d: &Path) -> (i32, String) {
    run(&["check", "--dir", d.to_str().unwrap()])
}
#[cfg(unix)]
fn file(d: &Path, name: &str) -> PathBuf {
    d.join("ledger").join(name)
}
/// Take the last line (with its newline) off a ledger file and return it.
#[cfg(unix)]
fn take_last_line(d: &Path, name: &str) -> String {
    let p = file(d, name);
    let t = std::fs::read_to_string(&p).unwrap();
    let at = t.trim_end_matches('\n').rfind('\n').map_or(0, |i| i + 1);
    std::fs::write(&p, &t[..at]).unwrap();
    t[at..].to_string()
}
#[cfg(unix)]
fn append(d: &Path, name: &str, text: &str) {
    std::fs::OpenOptions::new()
        .append(true)
        .open(file(d, name))
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}
/// `check` while `text` is appended to `name` a short time after it began.
#[cfg(unix)]
fn check_while_arriving(d: &Path, name: &str, text: &str) -> (i32, String) {
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(60));
            append(d, name, text);
        });
        check(d)
    })
}
#[cfg(unix)]
fn both(d: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(file(d, "records.log")).unwrap(),
        std::fs::read(file(d, "checkpoints.log")).unwrap(),
    )
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl1_check_and_anchor_export_beside_a_live_writer_never_call_a_sound_ledger_wrong() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 1);
    let stop = AtomicBool::new(false);
    let (looks, wrong) = std::thread::scope(|s| {
        let readers: Vec<_> = (0..3)
            .map(|r| {
                let (d, stop, root) = (&d, &stop, t.path());
                s.spawn(move || {
                    let (mut looks, mut wrong) = (0u32, Vec::new());
                    while !stop.load(Ordering::SeqCst) {
                        looks += 1;
                        let got = if r == 0 {
                            let out = root.join(format!("a{looks}.anchor"));
                            run(&[
                                "anchor",
                                "export",
                                "--dir",
                                d.to_str().unwrap(),
                                "--out",
                                out.to_str().unwrap(),
                            ])
                        } else {
                            check(d)
                        };
                        if got.0 != 0 {
                            wrong.push(got.1);
                        }
                    }
                    (looks, wrong)
                })
            })
            .collect();
        for i in 2..=300 {
            node::record(&d, &req(i)).unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        readers.into_iter().fold((0, Vec::new()), |mut a, r| {
            let (l, w) = r.join().unwrap();
            a.0 += l;
            a.1.extend(w);
            a
        })
    });
    assert!(looks >= 3, "the readers did not run");
    assert!(
        wrong.is_empty(),
        "{} of {looks} looks called a sound ledger wrong, e.g. {:?}",
        wrong.len(),
        wrong.first()
    );
    assert_eq!(check(&d).0, 0);
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl2_a_checkpoint_that_arrives_a_moment_after_its_record_is_waited_for() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 3);
    let line = take_last_line(&d, "checkpoints.log");
    let got = check_while_arriving(&d, "checkpoints.log", &line);
    assert_eq!(got, (0, "verdict: ok_unanchored".into()));
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl3_a_line_that_gets_its_end_a_moment_later_is_waited_for() {
    for name in ["records.log", "checkpoints.log"] {
        let t = tempfile::tempdir().unwrap();
        let d = ledger(t.path(), 3);
        let line = take_last_line(&d, name);
        let (a, b) = line.split_at(line.len() / 2);
        append(&d, name, a);
        let got = check_while_arriving(&d, name, b);
        assert_eq!(got, (0, "verdict: ok_unanchored".into()), "{name}");
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl4_a_fault_that_stays_has_the_same_verdict_every_time_and_reading_changes_nothing() {
    type Fault = (&'static str, fn(&Path), &'static str);
    let faults: [Fault; 6] = [
        (
            "a record no checkpoint covers",
            |d| drop(take_last_line(d, "checkpoints.log")),
            "verdict: checkpoint_mismatch",
        ),
        (
            "a checkpoint ahead of the records",
            |d| drop(take_last_line(d, "records.log")),
            "verdict: checkpoint_mismatch",
        ),
        (
            "no record at all",
            |d| std::fs::remove_file(file(d, "records.log")).unwrap(),
            "verdict: checkpoint_mismatch",
        ),
        (
            "no checkpoint at all",
            |d| std::fs::remove_file(file(d, "checkpoints.log")).unwrap(),
            "verdict: checkpoint_mismatch",
        ),
        (
            "a cut record line",
            |d| append(d, "records.log", "7265"),
            "verdict: format_error",
        ),
        (
            "a cut checkpoint line",
            |d| append(d, "checkpoints.log", "{\"counter\""),
            "verdict: format_error",
        ),
    ];
    for (what, make, want) in faults {
        let t = tempfile::tempdir().unwrap();
        let d = ledger(t.path(), 3);
        make(&d);
        let read = |n| std::fs::read(file(&d, n)).ok();
        let before = (read("records.log"), read("checkpoints.log"));
        for _ in 0..2 {
            assert_eq!(check(&d), (1, want.into()), "{what}");
        }
        assert_eq!(
            (read("records.log"), read("checkpoints.log")),
            before,
            "{what}: reading changed a file"
        );
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl5_a_wrong_line_that_arrives_while_the_reader_waits_is_judged_like_any_other() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 3);
    let line = take_last_line(&d, "checkpoints.log");
    let got = check_while_arriving(&d, "checkpoints.log", &forged(&line));
    assert_eq!(got, (1, "verdict: signature_invalid".into()));
}

/// One more character of another kind in the root of a checkpoint line: its signature no longer fits.
#[cfg(unix)]
fn forged(line: &str) -> String {
    let at = line.find("\"root\":\"").unwrap() + 8;
    let digit = if &line[at..=at] == "0" { "1" } else { "0" };
    format!("{}{digit}{}", &line[..at], &line[at + 1..])
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl6_a_fault_in_the_middle_is_an_alarm_every_time_while_a_writer_appends() {
    type Fault = (
        &'static str,
        fn(&mut Vec<String>, &mut Vec<String>),
        &'static str,
    );
    let faults: [Fault; 5] = [
        (
            "two sound records in the wrong order",
            |r, _| r.swap(1, 2),
            "verdict: checkpoint_mismatch",
        ),
        (
            "a record that is gone",
            |r, _| r[2].clear(),
            "verdict: checkpoint_mismatch",
        ),
        (
            "a checkpoint that is gone",
            |_, c| c[2].clear(),
            "verdict: checkpoint_mismatch",
        ),
        (
            "a checkpoint cut in the middle",
            |_, c| {
                let half = c[2].len() / 2;
                c[2].truncate(half);
            },
            "verdict: format_error",
        ),
        (
            "a forged checkpoint",
            |_, c| c[2] = forged(&c[2]),
            "verdict: signature_invalid",
        ),
    ];
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 40);
    let (records, checkpoints) = both(&d);
    let lines = |b: &[u8]| -> Vec<String> {
        String::from_utf8(b.to_vec())
            .unwrap()
            .lines()
            .map(|l| format!("{l}\n"))
            .collect()
    };
    for (what, make, want) in faults {
        let (mut r, mut c) = (lines(&records), lines(&checkpoints));
        make(&mut r, &mut c);
        std::fs::write(file(&d, "records.log"), r[..5].concat()).unwrap();
        std::fs::write(file(&d, "checkpoints.log"), c[..5].concat()).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                for i in 5..40 {
                    append(&d, "records.log", &r[i]);
                    std::thread::sleep(Duration::from_millis(5));
                    append(&d, "checkpoints.log", &c[i]);
                    std::thread::sleep(Duration::from_millis(5));
                }
                stop.store(true, Ordering::SeqCst);
            });
            let mut looks = 0;
            while looks == 0 || !stop.load(Ordering::SeqCst) {
                assert_eq!(check(&d), (1, want.into()), "{what}");
                looks += 1;
            }
        });
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl7_a_record_that_arrives_unsigned_while_the_reader_waits_is_not_passed_over() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 3);
    // the checkpoint is there first; the record that arrives is another sound one, not the one the checkpoint covers
    take_last_line(&d, "records.log");
    let first = std::fs::read_to_string(file(&d, "records.log")).unwrap();
    let other = format!("{}\n", first.lines().next().unwrap());
    let got = check_while_arriving(&d, "records.log", &other);
    assert_eq!(got, (1, "verdict: checkpoint_mismatch".into()));
}

/// All that `check` says, verdict and reasons, and how long it took.
#[cfg(unix)]
fn check_in_full(d: &Path) -> (i32, String, String, Duration) {
    let a: Vec<String> = ["check", "--dir", d.to_str().unwrap()]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let began = std::time::Instant::now();
    let code = cli::run(&a, &mut std::io::empty(), &mut out, &mut err);
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (code, text(out), text(err), began.elapsed())
}
#[cfg(unix)]
const NO_CHECKPOINT_YET: &str = "the last record has no checkpoint yet";

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl8_a_writer_that_pauses_between_a_record_and_its_checkpoint_is_waited_for() {
    // 1: the very first record of a ledger, which has no checkpoint before it
    for (records, pause) in [(3, 300), (3, 3_000), (1, 300)] {
        let t = tempfile::tempdir().unwrap();
        let d = ledger(t.path(), records);
        let line = take_last_line(&d, "checkpoints.log");
        let after = |text: String| {
            std::thread::scope(|s| {
                s.spawn(|| {
                    std::thread::sleep(Duration::from_millis(pause));
                    append(&d, "checkpoints.log", &text);
                });
                check(&d)
            })
        };
        // a wrong checkpoint that comes as late is judged like any other
        let wrong = after(forged(&line));
        assert_eq!(
            wrong,
            (1, "verdict: signature_invalid".into()),
            "{pause} ms"
        );
        take_last_line(&d, "checkpoints.log");
        let got = after(line);
        assert_eq!(got, (0, "verdict: ok_unanchored".into()), "{pause} ms");
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl9_only_one_sound_record_without_its_checkpoint_is_waited_for_longer_and_named() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 4);
    let sound = both(&d);
    let restore = || {
        std::fs::write(file(&d, "records.log"), &sound.0).unwrap();
        std::fs::write(file(&d, "checkpoints.log"), &sound.1).unwrap();
    };
    take_last_line(&d, "checkpoints.log");
    let (code, out, err, one) = check_in_full(&d);
    assert_eq!(code, 1);
    assert!(out.starts_with("verdict: checkpoint_mismatch\n"), "{out}");
    assert!(err.contains(NO_CHECKPOINT_YET), "{err}");
    let a = t.path().join("a.anchor");
    let args = ["anchor", "export", "--dir", d.to_str().unwrap(), "--out"];
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let args = [args, vec![a.to_str().unwrap().to_string()]].concat();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        cli::run(&args, &mut std::io::empty(), &mut out, &mut err),
        1
    );
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains(NO_CHECKPOINT_YET) && !a.exists(), "{err}");
    type Fault<'a> = (&'a str, &'a dyn Fn());
    let faults: [Fault; 5] = [
        ("no checkpoint at all", &|| {
            std::fs::write(file(&d, "checkpoints.log"), "").unwrap();
        }),
        ("two records without a checkpoint", &|| {
            take_last_line(&d, "checkpoints.log");
            take_last_line(&d, "checkpoints.log");
        }),
        ("a changed order before it", &|| {
            take_last_line(&d, "checkpoints.log");
            let text = String::from_utf8(sound.0.clone()).unwrap();
            let mut l: Vec<&str> = text.split_inclusive('\n').collect();
            l.swap(0, 1);
            std::fs::write(file(&d, "records.log"), l.concat()).unwrap();
        }),
        ("a checkpoint ahead", &|| {
            take_last_line(&d, "records.log");
        }),
        ("a last record of somebody else", &|| {
            take_last_line(&d, "checkpoints.log");
            take_last_line(&d, "records.log");
            append(&d, "records.log", "7265\n");
        }),
    ];
    for (what, make) in faults {
        restore();
        make();
        let (code, out, err, took) = check_in_full(&d);
        assert_eq!(code, 1, "{what}");
        assert!(out.starts_with("verdict: checkpoint_mismatch\n"), "{what}");
        assert!(!err.contains(NO_CHECKPOINT_YET), "{what}: {err}");
        if !what.contains("somebody else") {
            assert!(took < one, "{what}: waited {took:?}, one record {one:?}");
        }
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl10_a_first_record_without_a_checkpoint_is_not_called_sound_against_an_anchor() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 2);
    let a = t.path().join("a.anchor");
    let (d_, a_) = (d.to_str().unwrap(), a.to_str().unwrap());
    assert_eq!(run(&["anchor", "export", "--dir", d_, "--out", a_]).0, 0);
    take_last_line(&d, "records.log");
    std::fs::write(file(&d, "checkpoints.log"), "").unwrap();
    let args: Vec<String> = ["check", "--dir", d_, "--anchor", a_]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run(&args, &mut std::io::empty(), &mut out, &mut err);
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert_eq!(code, 1);
    assert!(out.starts_with("verdict: checkpoint_mismatch\n"), "{out}");
    assert!(!err.contains(NO_CHECKPOINT_YET), "{err}");
    // without the anchor there is nothing that says more was there
    let (_, _, err, _) = check_in_full(&d);
    assert!(err.contains(NO_CHECKPOINT_YET), "{err}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl11_a_ledger_cut_back_behind_an_anchor_is_not_called_sound_before_its_last_record() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 4);
    let a = t.path().join("a.anchor");
    let (d_, a_) = (d.to_str().unwrap(), a.to_str().unwrap());
    assert_eq!(run(&["anchor", "export", "--dir", d_, "--out", a_]).0, 0);
    take_last_line(&d, "records.log");
    take_last_line(&d, "checkpoints.log");
    take_last_line(&d, "checkpoints.log");
    let args: Vec<String> = ["check", "--dir", d_, "--anchor", a_]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run(&args, &mut std::io::empty(), &mut out, &mut err);
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, 1);
    assert!(out.starts_with(b"verdict: checkpoint_mismatch\n"));
    assert!(!err.contains(NO_CHECKPOINT_YET), "{err}");
}

/// `check` while `parts` are appended one after the other, each after its pause in milliseconds.
#[cfg(unix)]
fn check_while_parts_arrive(d: &Path, parts: &[(u64, &str, &str)]) -> (i32, String) {
    std::thread::scope(|s| {
        s.spawn(|| {
            for (pause, name, text) in parts {
                std::thread::sleep(Duration::from_millis(*pause));
                append(d, name, text);
            }
        });
        check(d)
    })
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl12_a_checkpoint_line_seen_half_written_after_a_long_wait_is_waited_for() {
    // 300 ms: more looks with nothing added than a missing line gets; 3,000 ms: more looks than a changing file gets
    for pause in [300, 3_000] {
        let t = tempfile::tempdir().unwrap();
        let d = ledger(t.path(), 3);
        let line = take_last_line(&d, "checkpoints.log");
        for (text, want) in [
            (forged(&line), (1, "verdict: signature_invalid".to_string())),
            (line.clone(), (0, "verdict: ok_unanchored".to_string())),
        ] {
            let (a, b) = text.split_at(text.len() / 2);
            let parts = [(pause, "checkpoints.log", a), (50, "checkpoints.log", b)];
            assert_eq!(check_while_parts_arrive(&d, &parts), want, "{pause} ms");
            take_last_line(&d, "checkpoints.log");
        }
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl13_half_a_line_that_comes_last_of_several_after_a_long_wait_is_waited_for() {
    for pause in [300, 3_000] {
        let t = tempfile::tempdir().unwrap();
        let d = ledger(t.path(), 4);
        let (cp4, cp3) = (
            take_last_line(&d, "checkpoints.log"),
            take_last_line(&d, "checkpoints.log"),
        );
        let r4 = take_last_line(&d, "records.log");
        // the checkpoint that was missing comes together with the next record, and one of the two next lines comes in halves
        let (a, b) = r4.split_at(r4.len() / 2);
        let record_cut = [
            (pause, "records.log", a),
            (0, "checkpoints.log", cp3.as_str()),
            (50, "records.log", b),
            (50, "checkpoints.log", cp4.as_str()),
        ];
        let got = check_while_parts_arrive(&d, &record_cut);
        assert_eq!(got, (0, "verdict: ok_unanchored".into()), "record, {pause}");
        for name in ["checkpoints.log", "checkpoints.log", "records.log"] {
            take_last_line(&d, name);
        }
        let two = format!("{cp3}{cp4}");
        let (a, b) = two.split_at(cp3.len() + cp4.len() / 2);
        let checkpoint_cut = [
            (pause, "records.log", r4.as_str()),
            (0, "checkpoints.log", a),
            (50, "checkpoints.log", b),
        ];
        let got = check_while_parts_arrive(&d, &checkpoint_cut);
        assert_eq!(
            got,
            (0, "verdict: ok_unanchored".into()),
            "checkpoint, {pause}"
        );
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl14_a_line_that_stays_cut_after_a_long_wait_is_a_format_error_and_the_wait_ends() {
    for pause in [300, 3_000] {
        let t = tempfile::tempdir().unwrap();
        let d = ledger(t.path(), 3);
        let line = take_last_line(&d, "checkpoints.log");
        let half = &line[..line.len() / 2];
        for name in ["checkpoints.log", "records.log"] {
            let text = if name == "records.log" { "7265" } else { half };
            let before = std::fs::read(file(&d, name)).unwrap();
            let began = std::time::Instant::now();
            let got = check_while_parts_arrive(&d, &[(pause, name, text)]);
            let took = began.elapsed();
            assert_eq!(got, (1, "verdict: format_error".into()), "{name}, {pause}");
            // the line got its short time after it began to arrive, and no more than that
            let most = Duration::from_millis(pause + 2_000);
            let least = Duration::from_millis(pause + 200);
            assert!(took >= least && took < most, "{name}, {pause}: {took:?}");
            std::fs::write(file(&d, name), before).unwrap();
        }
    }
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl15_a_line_that_never_ends_does_not_hold_the_reader() {
    let t = tempfile::tempdir().unwrap();
    let d = ledger(t.path(), 3);
    let stop = AtomicBool::new(false);
    let (got, took) = std::thread::scope(|s| {
        s.spawn(|| {
            // two bytes at a time, for as long as the reader looks; far below the longest line
            for _ in 0..3_000 {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                append(&d, "records.log", "72");
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        std::thread::sleep(Duration::from_millis(30));
        let began = std::time::Instant::now();
        let got = check(&d);
        stop.store(true, Ordering::SeqCst);
        (got, began.elapsed())
    });
    assert_eq!(got, (1, "verdict: format_error".into()));
    assert!(took < Duration::from_secs(25), "{took:?}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn cl16_a_checkpoint_seen_before_its_record_after_a_long_wait_is_waited_for() {
    for pause in [300, 1_000] {
        let t = tempfile::tempdir().unwrap();
        let d = ledger(t.path(), 4);
        let cp4 = take_last_line(&d, "checkpoints.log");
        let cp3 = take_last_line(&d, "checkpoints.log");
        let r4 = take_last_line(&d, "records.log");
        // what a reader sees that read the records just before a writer added the next record and both checkpoints
        let both = format!("{cp3}{cp4}");
        let parts = [
            (pause, "checkpoints.log", both.as_str()),
            (50, "records.log", r4.as_str()),
        ];
        let got = check_while_parts_arrive(&d, &parts);
        assert_eq!(got, (0, "verdict: ok_unanchored".into()), "{pause} ms");
    }
}
