//! `verify`, `status` and `work export` beside a program that is writing. A checkpoint is written after its record, so the records that the
//! newest whole checkpoint line counts are there and signed: they are the answer while the ledger is seen to grow, and it says that newer
//! records are being written. A ledger that nobody writes to is judged as before. Keys are fixed synthetic test seeds. No network.
#![cfg(unix)] // Unix only: loads the node key, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_gate::node;
use entropa_gate::work::{configure, record_work, set_revocations};
use entropa_ledger::Handle;
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const RECORDS: &str = "records.log";
const CHECKPOINTS: &str = "checkpoints.log";
/// Only against hanging: what a test claims is what was answered, not how soon.
const HANGS: Duration = Duration::from_secs(20);
const NEWER: &str = "newer records are being written";
const NOT_COVERED: &str = "the last checkpoint does not cover every record";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
fn request(n: usize) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-{n}","provider":"vertex","model_id":"m","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_700_000_000 + n
    )
}
const MALFORMED: &str = "the ledger does not match its checkpoints or is malformed";
/// The four ledgers with one place that opens them: decisions and work, each with records of version 1 or 2.
const ALL: [Kind; 4] = [(false, false), (false, true), (true, false), (true, true)];
/// Whether it is the work ledger, and whether it holds version 2 records.
type Kind = (bool, bool);

/// A node, and the lines of a ledger of its own with `n` records. The files hold the first `there` of them.
struct Lines {
    _t: tempfile::TempDir,
    dir: PathBuf,
    work: bool,
    records: Vec<String>,
    checkpoints: Vec<String>,
}
impl Lines {
    fn new(n: usize, there: usize) -> Lines {
        Lines::of((false, false), n, there)
    }
    fn of((work, version_2): Kind, n: usize, there: usize) -> Lines {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("node");
        entropa_gate::keys::init(&dir).unwrap();
        let program = |args: &[&str]| {
            let o = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
                .args(args)
                .args(["--dir", dir.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}");
        };
        let now = 1_700_000_000;
        let issuer = Probe::spawn();
        if work {
            let subjects = [("bob", Handle::BuilderAgent)];
            configure(&dir, &issuer.pubkey_hex(), "synthetic", &subjects).unwrap();
            set_revocations(&dir, &empty_revocations(&issuer, now)).unwrap();
        }
        if version_2 {
            let more = ["--no-tenant", "--no-handle", "--synthetic", "yes"];
            program(&[&["names"], &more[..], &["--auditors-read-v2"]].concat());
        }
        let claims = Claims {
            token_id: format!("{:032x}", 1),
            subject: "bob".into(),
            tier: Tier::T1,
            corpora: vec![],
            actions: vec!["record:finding".into()],
            spend_cap: 0,
            rate_cap: 1_000,
            not_before: now - 60,
            expiry: now + 86_400,
            audience: "synthetic".into(),
            parent: None,
        };
        let token = issue_a(&issuer, &claims).unwrap();
        let sub = dir.join(if work { "work" } else { "ledger" });
        let lines = |f: &str| -> Vec<String> {
            let text = std::fs::read_to_string(sub.join(f)).unwrap_or_default();
            text.split_inclusive('\n').map(String::from).collect()
        };
        // a ledger of version 2 begins with the owner's own record
        for i in lines(RECORDS).len()..n {
            if work {
                let e = format!(
                    r#"{{"event":"finding","finding_id":"f-{i}","severity":"low","ts":{now}}}"#
                );
                record_work(&dir, &token, &e, now).unwrap();
            } else {
                node::record(&dir, &request(i)).unwrap();
            }
        }
        let (records, checkpoints) = (lines(RECORDS), lines(CHECKPOINTS));
        assert_eq!((records.len(), checkpoints.len()), (n, n));
        let l = Lines {
            _t: t,
            dir,
            work,
            records,
            checkpoints,
        };
        l.hold(there, there);
        l
    }
    fn hold(&self, records: usize, checkpoints: usize) {
        self.write(RECORDS, &self.records[..records].concat());
        self.write(CHECKPOINTS, &self.checkpoints[..checkpoints].concat());
    }
    fn sub(&self) -> PathBuf {
        self.dir.join(if self.work { "work" } else { "ledger" })
    }
    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.sub().join(name), text).unwrap();
    }
    fn add(&self, name: &str, text: &str) {
        std::fs::OpenOptions::new()
            .append(true)
            .open(self.sub().join(name))
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    fn files(&self) -> [Vec<u8>; 2] {
        [RECORDS, CHECKPOINTS].map(|f| std::fs::read(self.sub().join(f)).unwrap())
    }
    /// Exit code, standard output and standard error of the program.
    fn run(&self, cmd: &str) -> (i32, String, String) {
        let of_work = self.work.then_some("work");
        let o = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
            .args(of_work)
            .args([cmd, "--dir", self.dir.to_str().unwrap()])
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (o.status.code().unwrap(), text(o.stdout), text(o.stderr))
    }
    /// `cmd` while `write` runs beside it; `write` gets what says that the command has ended.
    fn beside(&self, cmd: &str, write: impl Fn(&AtomicBool) + Sync) -> (i32, String, String) {
        let ended = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| write(&ended));
            let got = self.run(cmd);
            ended.store(true, Ordering::SeqCst);
            got
        })
    }
}
/// The number of records an answer of `verify` counts, which is the number of its checkpoints here.
fn counted(out: &str) -> usize {
    let n = |k: &str| -> usize {
        let v = out.split_whitespace().find_map(|w| w.strip_prefix(k));
        v.unwrap_or_else(|| panic!("{out}")).parse().unwrap()
    };
    assert!(out.starts_with("OK "), "{out}");
    assert_eq!(n("records="), n("checkpoints="), "{out}");
    n("records=")
}

/// (a) A writer that stands between a record and its checkpoint at every look, and goes on.
#[test]
fn bw1_beside_a_writer_that_is_always_in_the_middle_the_sealed_part_is_the_answer() {
    for kind in ALL {
        let l = Lines::of(kind, 60, 5);
        l.hold(6, 5);
        let start = Instant::now();
        let (code, out, err) = l.beside("verify", |ended| {
            for i in 5..59 {
                std::thread::sleep(ms(60));
                if ended.load(Ordering::SeqCst) {
                    return;
                }
                // The next record first, so that the checkpoint never covers every record: for a moment two wait, which a real writer
                // never leaves. bw10 and bw16 have the order of a real one.
                l.add(RECORDS, &l.records[i + 1]);
                l.add(CHECKPOINTS, &l.checkpoints[i]);
            }
        });
        assert_eq!(code, 0, "{kind:?}: {err}");
        assert!((5..59).contains(&counted(&out)), "{out}");
        assert!(err.contains(NEWER), "{err}");
        assert!(start.elapsed() < HANGS, "{:?}", start.elapsed());
    }
}

/// The same writer, asked again and again while it writes: not one refusal.
#[test]
fn bw16_a_writer_that_goes_on_is_never_the_reason_for_a_refusal() {
    let l = Lines::new(60, 5);
    l.hold(6, 5);
    let ended = AtomicBool::new(false);
    let (mut asked, mut refused) = (0, Vec::new());
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 5..59 {
                std::thread::sleep(ms(60));
                l.add(CHECKPOINTS, &l.checkpoints[i]);
                l.add(RECORDS, &l.records[i + 1]);
            }
            l.add(CHECKPOINTS, &l.checkpoints[59]);
            ended.store(true, Ordering::SeqCst);
        });
        while !ended.load(Ordering::SeqCst) {
            asked += 1;
            let (code, _, err) = l.run("verify");
            if code != 0 {
                refused.push(err);
            }
        }
    });
    assert!(
        refused.is_empty(),
        "{} of {asked}: {refused:#?}",
        refused.len()
    );
    assert!(asked >= 2, "{asked}");
}

/// A slow writer keeps every look waiting: the answer still comes, and this is about the longest it takes.
#[test]
fn bw17_beside_a_slow_writer_the_answer_comes_within_the_looks() {
    let l = Lines::new(60, 5);
    l.hold(6, 5);
    let start = Instant::now();
    let (code, out, err) = l.beside("verify", |ended| {
        for i in 5..59 {
            std::thread::sleep(ms(400));
            if ended.load(Ordering::SeqCst) {
                return;
            }
            l.add(RECORDS, &l.records[i + 1]);
            l.add(CHECKPOINTS, &l.checkpoints[i]);
        }
    });
    let took = start.elapsed();
    println!("one record each 400 ms: {out} after {took:?}");
    assert_eq!(code, 0, "{err}");
    assert!((6..59).contains(&counted(&out)), "{out}");
    assert!(err.contains(NEWER), "{err}");
    assert!(took < HANGS, "{took:?}");
}

/// (b) One whole record above the last checkpoint and nothing moves: refused as before, and no word of a writer.
#[test]
fn bw2_a_ledger_at_rest_is_judged_as_before() {
    for kind in ALL {
        let l = Lines::of(kind, 6, 5);
        let (code, out, err) = l.run("verify");
        assert_eq!((code, counted(&out)), (0, 5), "{err}");
        assert!(!err.contains(NEWER), "{err}");
        l.hold(6, 5);
        let before = l.files();
        let (code, out, err) = l.run("verify");
        assert_eq!((code, out.as_str()), (1, ""), "{kind:?}: {err}");
        assert!(err.contains(NOT_COVERED) && !err.contains(NEWER), "{err}");
        assert!(l.files() == before);
    }
}

/// (c), (d) What one writer cannot have left: two whole records, or a line that is no record, above the last checkpoint, while the file grows.
#[test]
fn bw3_a_leftover_that_is_not_one_writers_is_refused_while_the_file_grows() {
    for kind in ALL {
        let l = Lines::of(kind, 60, 5);
        let foreign = format!("{}\n", "ab".repeat(40));
        for (what, first) in [("two records", &l.records[5]), ("no record", &foreign)] {
            l.hold(5, 5);
            l.add(RECORDS, first);
            let (code, out, err) = l.beside("verify", |ended| {
                for r in &l.records[6..] {
                    if ended.load(Ordering::SeqCst) {
                        return;
                    }
                    l.add(RECORDS, r);
                    std::thread::sleep(ms(60));
                }
            });
            assert_eq!((code, out.as_str()), (1, ""), "{kind:?}, {what}: {err}");
            assert!(!err.contains(NEWER), "{what}: {err}");
        }
    }
}

/// The same waiting record beside somebody who only makes a cut line longer: no checkpoint ever comes.
#[test]
fn bw4_a_record_that_goes_on_waiting_is_refused_though_the_file_grows() {
    let l = Lines::new(6, 5);
    l.hold(6, 5);
    let (code, out, err) = l.beside("verify", |ended| {
        for _ in 0..200 {
            if ended.load(Ordering::SeqCst) {
                return;
            }
            l.add(RECORDS, "72");
            std::thread::sleep(ms(30));
        }
    });
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(!err.contains(NEWER), "{err}");
}

/// The good half of the rule before: one whole record and a cut line after it above the checkpoint, and then the checkpoint comes.
#[test]
fn bw14_a_waiting_record_with_half_of_the_next_one_after_it_is_a_writers() {
    for kind in ALL {
        let l = Lines::of(kind, 60, 5);
        let half = |i: usize| l.records[i].split_at(l.records[i].len() / 2);
        // there before the command begins
        l.add(RECORDS, &l.records[5]);
        l.add(RECORDS, half(6).0);
        let (code, out, err) = l.beside("verify", |ended| {
            for i in 5..57 {
                std::thread::sleep(ms(60));
                if ended.load(Ordering::SeqCst) {
                    return;
                }
                l.add(CHECKPOINTS, &l.checkpoints[i]);
                l.add(RECORDS, half(i + 1).1);
                l.add(RECORDS, half(i + 2).0);
            }
        });
        assert_eq!(code, 0, "{kind:?}: {err}");
        assert!((5..58).contains(&counted(&out)), "{out}");
        assert!(err.contains(NEWER), "{err}");
    }
}

/// (e) Fewer records than the last checkpoint counts, as storage shared between machines can show them: an answer only once they are there.
#[test]
fn bw5_fewer_records_than_the_checkpoint_counts_are_never_an_answer() {
    let l = Lines::new(6, 5);
    l.hold(5, 6);
    let (code, out, err) = l.run("verify");
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    let (code, out, err) = l.beside("verify", |_| {
        std::thread::sleep(ms(10));
        l.add(RECORDS, &l.records[5]);
    });
    assert_eq!((code, counted(&out)), (0, 6), "{err}");
}

/// (f) An older, shorter copy of the ledger put in its place is no writer's work.
#[test]
fn bw6_a_ledger_that_gets_shorter_is_not_taken_for_one_that_is_written() {
    let l = Lines::new(8, 5);
    l.hold(8, 7);
    let (code, out, err) = l.beside("verify", |_| {
        std::thread::sleep(ms(60));
        // still one record without a checkpoint, now of the older state
        l.hold(4, 3);
    });
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(!err.contains(NEWER), "{err}");
}

/// (g), (h) The last checkpoint line decides or refuses: the one before it is never taken in its place.
#[test]
fn bw7_a_last_checkpoint_line_that_is_damaged_is_refused_and_not_passed_over() {
    for kind in ALL {
        let l = Lines::of(kind, 30, 5);
        let whole = &l.checkpoints[4];
        let spaced = whole.replacen(':', ": ", 1);
        for (what, last) in [
            ("cut", &whole[..whole.len() / 2]),
            ("spaced", spaced.as_str()),
            ("empty", "\n"),
        ] {
            l.hold(5, 4);
            l.add(CHECKPOINTS, last);
            let (code, out, err) = l.run("verify");
            assert_eq!(
                (code, out.as_str()),
                (1, ""),
                "{kind:?}, {what}, at rest: {err}"
            );
            assert!(err.contains(MALFORMED), "{what}: {err}");
            let (code, out, err) = l.beside("verify", |ended| {
                // one record only, in small pieces: more than one would be refused for another reason
                for piece in l.records[5].as_bytes().chunks(200) {
                    if ended.load(Ordering::SeqCst) {
                        return;
                    }
                    l.add(RECORDS, std::str::from_utf8(piece).unwrap());
                    std::thread::sleep(ms(30));
                }
            });
            assert_eq!((code, out.as_str()), (1, ""), "{what}, growing: {err}");
            // the reason is the checkpoint line, not the records above the one before it
            assert!(
                err.contains(MALFORMED) && !err.contains(NEWER),
                "{what}: {err}"
            );
        }
    }
}

/// A line whose second half comes 50 or 150 ms after the first is waited for by every command that opens the ledger for reading.
#[test]
fn bw8_a_line_in_two_halves_is_waited_for() {
    let l = Lines::new(6, 6);
    let mut wrong = Vec::new();
    for cmd in ["verify", "status"] {
        for name in [RECORDS, CHECKPOINTS] {
            for (first, second) in [(0, 50), (0, 150), (60, 50), (60, 150)] {
                l.hold(if name == RECORDS { 5 } else { 6 }, 5);
                let line = if name == RECORDS {
                    &l.records[5]
                } else {
                    &l.checkpoints[5]
                };
                let (a, b) = line.split_at(line.len() / 2);
                if first == 0 {
                    l.add(name, a);
                }
                let (code, out, err) = l.beside(cmd, |_| {
                    if first > 0 {
                        std::thread::sleep(ms(first));
                        l.add(name, a);
                    }
                    std::thread::sleep(ms(second));
                    l.add(name, b);
                    if name == RECORDS {
                        l.add(CHECKPOINTS, &l.checkpoints[5]);
                    }
                });
                if code != 0 {
                    wrong.push(format!("{cmd} {name} {first}+{second}: {out}{err}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} of 16: {wrong:#?}", wrong.len());
}

/// A cut last line that stays is refused with the words of before, and the wait for it ends.
#[test]
fn bw9_a_line_that_stays_cut_is_refused_as_before() {
    let l = Lines::new(6, 5);
    for (name, half) in [(RECORDS, "7265"), (CHECKPOINTS, "{\"root")] {
        l.hold(5, 5);
        l.add(name, half);
        let before = l.files();
        let start = Instant::now();
        let (code, _, err) = l.run("status");
        assert_eq!(code, 1, "{name}: {err}");
        assert!(err.contains("file ends with a partial line"), "{err}");
        assert_eq!(l.run("verify").0, 1, "{name}");
        assert!(start.elapsed() < HANGS, "{:?}", start.elapsed());
        assert!(l.files() == before);
    }
}
/// The files of a ledger can be read by a user who may not write them: nothing here takes a lock or writes.
#[test]
fn bw10_reading_beside_a_writer_writes_nothing() {
    let l = Lines::new(30, 5);
    let names = |d: &Path| {
        let mut v: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        v.sort();
        v
    };
    let ledger = l.dir.join("ledger");
    let before = names(&ledger);
    l.hold(6, 5);
    #[cfg(unix)]
    std::fs::set_permissions(&ledger, PermissionsExt::from_mode(0o500)).unwrap();
    let (code, out, err) = l.beside("verify", |ended| {
        for i in 5..29 {
            std::thread::sleep(ms(60));
            if ended.load(Ordering::SeqCst) {
                return;
            }
            l.add(CHECKPOINTS, &l.checkpoints[i]);
            l.add(RECORDS, &l.records[i + 1]);
        }
    });
    #[cfg(unix)]
    std::fs::set_permissions(&ledger, PermissionsExt::from_mode(0o700)).unwrap();
    assert_eq!(code, 0, "{err}");
    assert!(counted(&out) >= 5);
    assert_eq!(names(&ledger), before);
}

/// `work export` of the same lines, held in the folder `work`: it copies files and checks nothing, so what they record does not matter.
/// Gives the answer and the two files of the copy, if one was made.
fn export(l: &Lines, write: impl Fn(&AtomicBool) + Sync) -> (i32, String, Option<[Vec<u8>; 2]>) {
    let work = l.dir.join("work");
    if !work.exists() {
        #[cfg(unix)]
        std::os::unix::fs::symlink("ledger", &work).unwrap();
    }
    let out = out_of(l);
    let ended = AtomicBool::new(false);
    let o = std::thread::scope(|s| {
        s.spawn(|| write(&ended));
        let o = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
            .args(["work", "export", "--dir", l.dir.to_str().unwrap()])
            .args(["--out", out.to_str().unwrap()])
            .output()
            .unwrap();
        ended.store(true, Ordering::SeqCst);
        o
    });
    let copy = o.status.success().then(|| {
        let files =
            [RECORDS, CHECKPOINTS].map(|f| std::fs::read(out.join("work").join(f)).unwrap());
        std::fs::rename(&out, l._t.path().join(format!("out-{:?}", Instant::now()))).unwrap();
        files
    });
    let err = String::from_utf8(o.stderr).unwrap();
    (o.status.code().unwrap(), err, copy)
}
fn out_of(l: &Lines) -> PathBuf {
    l._t.path().join("out")
}
fn whole(files: &[Vec<u8>; 2]) -> bool {
    files.iter().all(|f| f.is_empty() || f.ends_with(b"\n"))
}

/// A line that arrives late in two halves: the copy holds it whole, or the state before it, and never its first half.
#[test]
fn bw11_an_export_beside_a_slow_writer_never_ends_in_half_a_line() {
    let l = Lines::new(6, 5);
    let mut wrong = Vec::new();
    for name in [RECORDS, CHECKPOINTS] {
        for (first, second) in [(0, 50), (0, 150), (0, 250), (150, 50), (150, 150)] {
            l.hold(if name == RECORDS { 5 } else { 6 }, 5);
            let line = if name == RECORDS {
                &l.records[5]
            } else {
                &l.checkpoints[5]
            };
            let (a, b) = line.split_at(line.len() / 2);
            if first == 0 {
                l.add(name, a);
            }
            let (code, err, copy) = export(&l, |_| {
                if first > 0 {
                    std::thread::sleep(ms(first));
                    l.add(name, a);
                }
                std::thread::sleep(ms(second));
                l.add(name, b);
                if name == RECORDS {
                    l.add(CHECKPOINTS, &l.checkpoints[5]);
                }
            });
            if code != 0 || !copy.as_ref().is_some_and(whole) {
                wrong.push(format!("{name} {first}+{second}: {code} {err}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of 10: {wrong:#?}", wrong.len());
}

/// A line that goes on arriving and never ends: refused after a bound, and nothing is left where the copy was to go.
#[test]
fn bw12_an_export_beside_a_line_that_never_ends_is_refused_and_leaves_nothing() {
    let l = Lines::new(6, 5);
    let start = Instant::now();
    // the line has begun before the command does
    l.add(RECORDS, "72");
    let (code, err, copy) = export(&l, |ended| {
        for _ in 0..1_500 {
            if ended.load(Ordering::SeqCst) {
                return;
            }
            l.add(RECORDS, "72");
            std::thread::sleep(ms(20));
        }
    });
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("a writer is at work, try again"), "{err}");
    assert!(copy.is_none(), "a copy was left");
    let left = std::fs::read_dir(l._t.path()).unwrap().count();
    assert_eq!(left, 1, "something stands beside the node");
    assert!(!out_of(&l).exists());
    assert!(start.elapsed() < HANGS, "{:?}", start.elapsed());
}

/// A cut last line that stays is copied as it is, exit 0, and the program says that a verify will refuse the copy.
#[test]
fn bw13_an_export_of_a_ledger_with_a_cut_last_line_at_rest_says_so() {
    let l = Lines::new(6, 5);
    for (name, half) in [(RECORDS, "7265"), (CHECKPOINTS, "{\"root")] {
        l.hold(5, 5);
        l.add(name, half);
        let (code, err, copy) = export(&l, |_| {});
        assert_eq!(code, 0, "{name}: {err}");
        assert!(copy == Some(l.files()), "{name}: not what the node holds");
        let said = err.lines().any(|m| {
            m.contains(name) && m.contains("the last line is cut") && m.contains("verify")
        });
        assert!(said, "{name}: {err}");
    }
    l.hold(5, 5);
    let (code, err, copy) = export(&l, |_| {});
    assert_eq!((code, err.as_str()), (0, ""), "a sound ledger");
    assert!(copy.is_some_and(|c| whole(&c)));
}

/// The same, where something stands at the target already: it stays as it was.
#[test]
fn bw15_a_refused_export_changes_nothing_that_stands_at_the_target() {
    let l = Lines::new(6, 5);
    let out = out_of(&l);
    std::fs::create_dir_all(out.join("work")).unwrap();
    let kept = [out.join("kept"), out.join("work").join(RECORDS)];
    for p in &kept {
        std::fs::write(p, "as it was").unwrap();
    }
    // the line has begun before the command does
    l.add(RECORDS, "72");
    let (code, err, copy) = export(&l, |ended| {
        for _ in 0..1_500 {
            if ended.load(Ordering::SeqCst) {
                return;
            }
            l.add(RECORDS, "72");
            std::thread::sleep(ms(20));
        }
    });
    assert_eq!(code, 1, "{err}");
    assert!(copy.is_none());
    for p in &kept {
        assert_eq!(std::fs::read(p).unwrap(), b"as it was", "{p:?}");
    }
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2);
    assert_eq!(std::fs::read_dir(out.join("work")).unwrap().count(), 1);
}

/// The checkpoints go on, and two records always wait above the newest one: that is not one writer of this ledger.
#[test]
fn bw18_two_waiting_records_are_refused_also_when_the_checkpoints_go_on() {
    let l = Lines::new(60, 5);
    l.hold(7, 5);
    let (code, out, err) = l.beside("verify", |ended| {
        for i in 5..58 {
            std::thread::sleep(ms(60));
            if ended.load(Ordering::SeqCst) {
                return;
            }
            // the record first, so that no look finds only one
            l.add(RECORDS, &l.records[i + 2]);
            l.add(CHECKPOINTS, &l.checkpoints[i]);
        }
    });
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains(NOT_COVERED) && !err.contains(NEWER), "{err}");
}

/// A writer that goes on for a moment and then stays away: at rest again, so judged as one that a stopped writer left.
#[test]
fn bw19_a_writer_that_stops_after_a_newer_checkpoint_is_judged_as_at_rest() {
    let l = Lines::new(8, 5);
    l.hold(6, 5);
    let (code, out, err) = l.beside("verify", |_| {
        for i in [5, 6] {
            std::thread::sleep(ms(150));
            // the next record first, as in bw1
            l.add(RECORDS, &l.records[i + 1]);
            l.add(CHECKPOINTS, &l.checkpoints[i]);
        }
    });
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains(NOT_COVERED) && !err.contains(NEWER), "{err}");
}
