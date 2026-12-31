//! A record without a checkpoint is what a stop between the two lines leaves; nobody was told that it is recorded. The tiers writer moves
//! its bytes to `records.log.uncovered-N` and never signs over it, whoever put it there. And a writer that stays open answers a change of
//! `checkpoints.log` or `records.log` as one does that opens the ledger anew, also when the lengths stay the same. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../../nodecore/tests/scratch/mod.rs"]
mod scratch;
use entropa_core::Probe;
use entropa_ledger::{
    evidence_fields, ControlCode, Decision, EventFields, EvidenceRecord, Kind, LabelCode,
    ReasonCode,
};
use entropa_tiers::adapters::LedgerSink;
use entropa_tiers::append::{Failpoint, IncrementalLedger};
use entropa_tiers::{RecordSink, TierRecord};
use std::path::PathBuf;

fn key(tag: &str) -> Probe {
    let seed = blake3::hash(format!("set-aside-{tag}").as_bytes());
    Probe::from_signing_key_hex(&hex::encode(seed.as_bytes())).unwrap()
}
struct Dir {
    _t: scratch::Scratch,
    d: PathBuf,
}
impl Dir {
    fn new() -> Dir {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let t = scratch::Scratch::new(&format!("set-aside-{}-{n}", std::process::id()));
        let d = t.join("node");
        std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
        Dir { _t: t, d }
    }
    /// A ledger of `n` events, their times from `from` on, signed with the key of `tag`; and the writer, still open.
    fn with(tag: &str, from: u64, n: u64) -> (Dir, IncrementalLedger) {
        let d = Dir::new();
        let w = d.writer(tag);
        for i in 0..n {
            w.append_event(&event(from + i, tag)).unwrap();
        }
        (d, w)
    }
    fn writer(&self, tag: &str) -> IncrementalLedger {
        IncrementalLedger::new(self.d.clone(), Box::new(key(tag)))
    }
    fn at(&self, name: &str) -> PathBuf {
        self.d.join("evidence-ledger").join(name)
    }
    fn text(&self, name: &str) -> String {
        std::fs::read_to_string(self.at(name)).unwrap()
    }
    fn lines(&self, name: &str) -> Vec<String> {
        self.text(name).lines().map(str::to_string).collect()
    }
    /// The files of the ledger with their bytes, without the locks.
    fn all(&self) -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<_> = std::fs::read_dir(self.d.join("evidence-ledger"))
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.file_name().into_string().unwrap(), e.path()))
            .filter(|(n, _)| !n.ends_with("lock"))
            .map(|(n, p)| (n, std::fs::read(p).unwrap()))
            .collect();
        v.sort();
        v
    }
    fn verified(&self, tag: &str) -> Result<String, String> {
        entropa_platinum::verify_evidence_with(&self.d, &key(tag).pubkey_hex())
    }
    /// One more record line, and a stop before its checkpoint.
    fn stopped(&self, tag: &str, i: u64) {
        let w = self.writer(tag).with_failpoint(Failpoint::AfterRecord);
        assert!(w.append_event(&event(i, tag)).is_err());
    }
}
fn event(i: u64, tag: &str) -> EventFields {
    evidence_fields(&EvidenceRecord {
        kind: Kind::parse("evidence.policy").unwrap(),
        label: LabelCode::parse("policy_verdict").unwrap(),
        decision: Decision::Allow,
        reason: ReasonCode::parse("within_limits").unwrap(),
        control: ControlCode::parse("hitrust_01_access_control").unwrap(),
        total: 1,
        passed: 1,
        flagged: 0,
        detail: &format!("d{i}"),
        run_id: &format!("{i:064x}"),
        ts: 1_800_000_000 + i,
        key_id: entropa_approvals::key_id(&key(tag).pubkey_hex()),
    })
    .unwrap()
}
fn counts(n: usize) -> Result<String, String> {
    Ok(format!("OK records={n} checkpoints={n}"))
}

#[test]
fn ts1_a_record_a_stop_left_is_set_aside_by_the_next_append_and_its_event_is_recorded_once_when_given_again(
) {
    for before in [0u64, 1, 4] {
        for by_repair in [false, true] {
            let what = format!("after {before}, by repair: {by_repair}");
            let (d, _) = Dir::with("a", 0, before);
            d.stopped("a", before);
            let left = d.lines("records.log").pop().unwrap() + "\n";
            let w = d.writer("a");
            if by_repair {
                assert_eq!(w.repair(), Ok(true), "{what}");
                assert_eq!(w.repair(), Ok(false), "{what}: once");
                assert_eq!(d.lines("records.log").len() as u64, before, "{what}");
            }
            // the event whose caller had no answer
            assert_eq!(
                w.append_event(&event(before, "a")),
                Ok(before as usize),
                "{what}"
            );
            assert_eq!(d.text("records.log.uncovered-1"), left, "{what}");
            assert_eq!(d.verified("a"), counts(before as usize + 1), "{what}");
        }
    }
}

#[test]
fn ts2_a_genuine_record_that_somebody_put_there_never_becomes_signed_history() {
    let (d, _) = Dir::with("a", 0, 4);
    let (other, _) = Dir::with("a", 50, 1);
    let foreign = other.text("records.log");
    std::fs::write(d.at("records.log"), d.text("records.log") + &foreign).unwrap();
    assert_eq!(d.writer("a").append_event(&event(4, "a")), Ok(4));
    assert_eq!(d.text("records.log.uncovered-1"), foreign);
    assert!(!d.text("records.log").contains(foreign.trim_end()));
    assert_eq!(d.verified("a"), counts(5));
}

#[test]
fn ts3_a_second_stop_makes_a_second_file_and_leaves_the_first() {
    let (d, _) = Dir::with("a", 0, 2);
    for n in 1..=3u64 {
        d.stopped("a", 10 + n);
        let left = d.lines("records.log").pop().unwrap() + "\n";
        d.writer("a").append_event(&event(20 + n, "a")).unwrap();
        assert_eq!(d.text(&format!("records.log.uncovered-{n}")), left);
        let files = d.all();
        let aside = files.iter().filter(|(f, _)| f.contains("uncovered"));
        assert_eq!(aside.count() as u64, n);
    }
    assert_eq!(d.verified("a"), counts(5));
}

// Unix only: a folder that takes no new file is made with permissions
#[cfg(unix)]
#[test]
fn ts4_when_the_bytes_cannot_be_kept_nothing_is_dropped() {
    use std::os::unix::fs::PermissionsExt;
    let (d, _) = Dir::with("a", 0, 3);
    d.stopped("a", 3);
    let before = d.all();
    let dir = d.d.join("evidence-ledger");
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o555);
    let may_write = std::fs::write(dir.join("probe"), "").is_ok();
    let r = d.writer("a").append_event(&event(4, "a"));
    mode(0o755);
    assert!(!may_write, "run as a user whom permissions bind");
    assert!(r.is_err(), "{r:?}");
    assert_eq!(d.all(), before);
}

#[test]
fn ts5_a_writer_that_stayed_open_sets_aside_what_another_one_left() {
    let (d, w) = Dir::with("a", 0, 3);
    d.stopped("a", 3);
    assert_eq!(w.append_event(&event(4, "a")), Ok(3));
    assert!(d.at("records.log.uncovered-1").exists());
    assert_eq!(d.verified("a"), counts(4));
    // and its own, after its own append failed between the two lines
    let own = d.writer("a").with_failpoint(Failpoint::AfterRecord);
    assert!(own.append_event(&event(5, "a")).is_err());
    assert_eq!(own.repair(), Ok(true));
    assert_eq!(d.verified("a"), counts(4));
}

/// The checkpoints cut back by one line: the newest record, though acknowledged, looks like one a stop left. Exactly that one goes aside.
#[test]
fn ts7_checkpoints_cut_back_by_one_line_cost_one_record_not_one_for_each_append() {
    let (d, _) = Dir::with("a", 0, 5);
    let c = d.lines("checkpoints.log");
    std::fs::write(d.at("checkpoints.log"), c[..4].join("\n") + "\n").unwrap();
    let w = d.writer("a");
    assert_eq!(w.append_event(&event(10, "a")), Ok(4));
    assert_eq!(w.append_event(&event(11, "a")), Ok(5));
    assert_eq!(d.writer("a").append_event(&event(12, "a")), Ok(6));
    let files = d.all();
    let aside: Vec<_> = files
        .iter()
        .filter(|(f, _)| f.contains("uncovered"))
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(d.lines("records.log.uncovered-1").len(), 1);
    assert_eq!(d.verified("a"), counts(7));
}

/// The first a-f letter after the middle of the line as a capital.
fn capital(line: &str) -> String {
    let m = line.len() / 2;
    let at = m + line[m..].find(|c: char| ('a'..='f').contains(&c)).unwrap();
    format!(
        "{}{}{}",
        &line[..at],
        line[at..=at].to_uppercase(),
        &line[at + 1..]
    )
}

#[test]
fn ts8_a_change_that_keeps_the_lengths_is_answered_by_an_open_writer_as_by_one_that_opens_anew() {
    let (same, _) = Dir::with("a", 100, 6);
    let (other, _) = Dir::with("b", 100, 6);
    type Change = Box<dyn Fn(&mut Vec<String>)>;
    let (s, o) = (
        same.lines("checkpoints.log"),
        other.lines("checkpoints.log"),
    );
    let (s2, s3, own) = (s.clone(), s.clone(), same.lines("records.log"));
    let changes: Vec<(&str, &str, Change)> = vec![
        (
            "a capital in line 1",
            "checkpoints.log",
            Box::new(|l| l[0] = capital(&l[0])),
        ),
        (
            "a capital in line 3",
            "checkpoints.log",
            Box::new(|l| l[2] = capital(&l[2])),
        ),
        (
            "a capital in the last line",
            "checkpoints.log",
            Box::new(|l| l[5] = capital(&l[5])),
        ),
        (
            "another ledger's file, same key",
            "checkpoints.log",
            Box::new(move |l| *l = s.clone()),
        ),
        (
            "another ledger's file, another key",
            "checkpoints.log",
            Box::new(move |l| *l = o.clone()),
        ),
        (
            "the last three from another ledger",
            "checkpoints.log",
            Box::new(move |l| l[3..].clone_from_slice(&s2[3..])),
        ),
        (
            "line 3 of another ledger",
            "checkpoints.log",
            Box::new(move |l| l[2] = s3[2].clone()),
        ),
        (
            "lines 3 and 4 swapped",
            "checkpoints.log",
            Box::new(|l| l.swap(2, 3)),
        ),
        (
            "a record of another ledger",
            "records.log",
            Box::new(move |l| l[2] = own[2].clone()),
        ),
        (
            "two records swapped",
            "records.log",
            Box::new(|l| l.swap(2, 3)),
        ),
    ];
    let mut wrong = Vec::new();
    for (what, file, change) in &changes {
        let (d, open) = Dir::with("a", 0, 6);
        let text = d.text(file);
        let mut l = d.lines(file);
        change(&mut l);
        let new = l.join("\n") + "\n";
        assert!(new.len() == text.len() && new != text, "{what}");
        // the time of the change is another than that of the last append, whatever the step of the clock
        let put = |t: &str| {
            std::fs::write(d.at(file), t).unwrap();
            let f = std::fs::File::options()
                .write(true)
                .open(d.at(file))
                .unwrap();
            let past = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
            f.set_modified(past).unwrap();
        };
        put(&new);
        let before = d.all();
        let r = open.append_event(&event(6, "a"));
        let after = d.all();
        // the same state once more, and a writer that opens the ledger anew
        for (f, b) in &before {
            std::fs::write(d.at(f), b).unwrap();
        }
        let anew = d.writer("a").append_event(&event(6, "a"));
        if r != anew || (r.is_err() && after != before) {
            wrong.push(format!("{what}: open {r:?}, anew {anew:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

#[test]
fn ts9_a_line_changed_put_back_and_changed_again_between_the_appends_of_an_open_writer() {
    let (d, w) = Dir::with("a", 0, 6);
    let good = d.lines("checkpoints.log");
    let set = |line: &str| {
        let mut l = d.lines("checkpoints.log");
        l[2] = line.to_string();
        std::fs::write(d.at("checkpoints.log"), l.join("\n") + "\n").unwrap();
        let f = std::fs::File::options()
            .write(true)
            .open(d.at("checkpoints.log"))
            .unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
        f.set_modified(past).unwrap();
    };
    for round in 0..2 {
        set(&capital(&good[2]));
        let before = d.all();
        let r = w.append_event(&event(10 + round, "a"));
        assert!(r.is_err(), "round {round}: {r:?}");
        assert_eq!(d.all(), before, "round {round}");
        set(&good[2]);
        assert_eq!(
            w.append_event(&event(10 + round, "a")),
            Ok(6 + round as usize)
        );
    }
    assert_eq!(d.verified("a"), counts(8));
}

#[test]
fn ts6_the_writer_and_the_sink_say_what_they_set_aside_and_where() {
    let (d, w) = Dir::with("a", 0, 2);
    assert!(w.set_aside().is_empty());
    d.stopped("a", 2);
    w.append_event(&event(3, "a")).unwrap();
    d.stopped("a", 4);
    w.append_event(&event(5, "a")).unwrap();
    let said = w.set_aside();
    assert_eq!(said.len(), 2, "{said:?}");
    for (i, line) in said.iter().enumerate() {
        let file = format!("records.log.uncovered-{}", i + 1);
        assert!(line.contains(&file) && d.at(&file).exists(), "{line}");
    }
    d.stopped("a", 6);
    let sink = LedgerSink::new(d.d.clone(), Box::new(key("a")));
    sink.write(&TierRecord {
        label: "token_used",
        ts: 1_800_000_100,
        decision: "allowed",
        reason: "allowed".into(),
        tier: None,
        action: "read_corpus",
        token_hash: None,
        policy_hash: "0".repeat(64),
        request_hash: "0".repeat(64),
    })
    .unwrap();
    let said = sink.set_aside();
    assert!(
        said.len() == 1 && said[0].contains("uncovered-3"),
        "{said:?}"
    );
}

/// An older line changed in place to the same length, with the file's time put back, shows in no fingerprint: the whole look after every
/// 1,000 appends finds it.
#[test]
fn ts10_a_change_that_leaves_no_trace_is_found_by_the_whole_look_within_a_thousand_appends() {
    let (d, w) = Dir::with("a", 0, 6);
    let at = d.at("checkpoints.log");
    let time = std::fs::metadata(&at).unwrap().modified().unwrap();
    let mut l = d.lines("checkpoints.log");
    l[0] = capital(&l[0]);
    std::fs::write(&at, l.join("\n") + "\n").unwrap();
    let f = std::fs::File::options().write(true).open(&at).unwrap();
    f.set_modified(time).unwrap();
    let mut before = d.all();
    for i in 0..=1_000 {
        if w.append_event(&event(10 + i, "a")).is_err() {
            assert_eq!(d.all(), before, "nothing was written");
            return;
        }
        if i > 990 {
            before = d.all();
        }
    }
    panic!("1,001 appends, and the changed line was never seen");
}

/// A record line is taken only as this writer writes it, in lower-case hex and ended by one newline, as the readers take it: over any other
/// it would write on into a ledger that no longer verifies.
#[test]
fn ts11_a_record_line_in_another_form_is_refused_by_every_writer_before_anything_is_written() {
    type Change = fn(&str) -> String;
    let changes: [(&str, Change); 3] = [
        ("one letter in capitals", |l| {
            let at = l.find(|c: char| c.is_ascii_lowercase()).unwrap();
            format!("{}{}{}", &l[..at], l[at..=at].to_uppercase(), &l[at + 1..])
        }),
        ("all in capitals", |l| l.to_uppercase()),
        ("a carriage return at its end", |l| format!("{l}\r")),
    ];
    for (what, change) in changes {
        // the last record stands without its checkpoint in the second round
        for (at, waiting) in [(0usize, false), (3, false), (5, false), (6, true)] {
            let what = format!("{what}, line {at}");
            let (d, open) = Dir::with("a", 0, 6);
            if waiting {
                d.stopped("a", 6);
            }
            let mut l = d.lines("records.log");
            l[at] = change(&l[at]);
            std::fs::write(d.at("records.log"), l.join("\n") + "\n").unwrap();
            assert!(d.verified("a").is_err(), "{what}: the reader takes it");
            let before = d.all();
            let new = d.writer("a");
            for r in [
                new.append_event(&event(9, "a")).map(|_| ()),
                new.repair().map(|_| ()),
                open.append_event(&event(9, "a")).map(|_| ()),
            ] {
                let e = r.expect_err(&what);
                assert!(e.contains("lower-case hex"), "{what}: {e}");
            }
            assert_eq!(d.all(), before, "{what}: nothing written");
        }
    }
}

#[test]
fn ts12_a_record_line_changed_without_a_trace_is_found_by_the_whole_look_within_a_thousand_appends()
{
    let (d, w) = Dir::with("a", 0, 6);
    let at = d.at("records.log");
    let time = std::fs::metadata(&at).unwrap().modified().unwrap();
    let mut l = d.lines("records.log");
    l[0] = l[0].to_uppercase();
    std::fs::write(&at, l.join("\n") + "\n").unwrap();
    let f = std::fs::File::options().write(true).open(&at).unwrap();
    f.set_modified(time).unwrap();
    for i in 0..=1_000 {
        let before = (i > 990).then(|| d.all());
        if w.append_event(&event(10 + i, "a")).is_err() {
            assert!(before.is_none_or(|b| b == d.all()), "nothing was written");
            return;
        }
    }
    panic!("1,001 appends, and the changed line was never seen");
}

/// A stop between the side file and the cut leaves the line in both. The next append cuts, and writes no second copy.
#[test]
fn ts13_a_line_that_is_kept_already_is_not_saved_a_second_time() {
    for others in 0..3usize {
        let (d, _) = Dir::with("a", 0, 2);
        d.stopped("a", 2);
        let left = d.lines("records.log").pop().unwrap() + "\n";
        for k in 1..=others {
            // of an earlier stop, or cut short by a full disk
            std::fs::write(
                d.at(&format!("records.log.uncovered-{k}")),
                &left[..left.len() / (k + 1)],
            )
            .unwrap();
        }
        let kept = format!("records.log.uncovered-{}", others + 1);
        std::fs::write(d.at(&kept), &left).unwrap();
        let sides = || d.all().into_iter().filter(|(n, _)| n.contains("uncovered"));
        let before: Vec<_> = sides().collect();
        let w = d.writer("a");
        assert_eq!(w.append_event(&event(3, "a")), Ok(2), "{others}");
        assert_eq!(sides().collect::<Vec<_>>(), before, "{others}");
        let said = w.set_aside();
        assert!(said.len() == 1 && said[0].contains(&kept), "{said:?}");
        assert_eq!(d.verified("a"), counts(3), "{others}");
        // another line gets a file of its own
        d.stopped("a", 30);
        w.append_event(&event(31, "a")).unwrap();
        assert_eq!(sides().count(), others + 2, "{others}");
        // the newest file only: that an older one holds the line does not count
        std::fs::write(d.at("records.log"), d.text("records.log") + &left).unwrap();
        w.append_event(&event(32, "a")).unwrap();
        assert_eq!(sides().count(), others + 3, "{others}");
        assert_eq!(
            d.text(&format!("records.log.uncovered-{}", others + 3)),
            left
        );
    }
}

/// What looks like the kept copy and is the record file itself, under another name, is no copy.
#[cfg(unix)]
#[test]
fn ts14_a_link_to_the_record_file_is_never_taken_for_the_kept_copy() {
    for hard in [true, false] {
        let d = Dir::new();
        d.stopped("a", 0);
        let left = d.text("records.log");
        let (file, link) = (d.at("records.log"), d.at("records.log.uncovered-1"));
        if hard {
            std::fs::hard_link(&file, &link).unwrap();
        } else {
            std::os::unix::fs::symlink(&file, &link).unwrap();
        }
        d.writer("a").append_event(&event(1, "a")).unwrap();
        assert_eq!(d.text("records.log.uncovered-2"), left, "hard: {hard}");
        assert_eq!(d.verified("a"), counts(1), "hard: {hard}");
    }
}

/// A caller that asks again and again while a file cannot be written leaves nothing behind.
#[cfg(unix)]
#[test]
fn ts15_a_file_that_cannot_be_written_refuses_the_append_before_anything_is_saved_or_cut() {
    use std::os::unix::fs::PermissionsExt;
    for file in ["records.log", "checkpoints.log"] {
        for waiting in [false, true] {
            let what = format!("{file}, waiting: {waiting}");
            let (d, open) = Dir::with("a", 0, 3);
            if waiting {
                d.stopped("a", 3);
            }
            let mode = |m| {
                let p = std::fs::Permissions::from_mode(m);
                std::fs::set_permissions(d.at(file), p).unwrap();
            };
            mode(0o400);
            let before = d.all();
            for _ in 0..3 {
                for w in [&open, &d.writer("a")] {
                    let e = w.append_event(&event(5, "a")).expect_err(&what);
                    assert!(e.contains(file), "{what}: {e}");
                    assert_eq!(d.all(), before, "{what}");
                }
            }
            if waiting {
                assert!(d.writer("a").repair().is_err(), "{what}");
                assert_eq!(d.all(), before, "{what}: repair");
            }
            mode(0o600);
            assert_eq!(open.append_event(&event(5, "a")), Ok(3), "{what}");
            assert_eq!(d.verified("a"), counts(4), "{what}");
        }
    }
}
