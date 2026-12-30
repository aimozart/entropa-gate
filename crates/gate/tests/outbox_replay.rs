//! Working off the outbox: a stop at any point leaves every event recorded or still waiting, and the next replay leaves each in the
//! ledger exactly once. One call opens and checks the ledger once, however many events wait. Test keys only; no network.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_gate::work::{
    configure, outbox_pending, read_work, record_work, replay_outbox, set_revocations, verify_work,
    WorkError,
};
#[cfg(unix)]
use entropa_ledger::durable::seam::writer_opens;
#[cfg(unix)]
use entropa_ledger::{FileStore, Handle};
#[cfg(unix)]
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
const NOW: u64 = 1_800_000_000;
#[cfg(unix)]
const AUD: &str = "work-node-1";

#[cfg(unix)]
struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    bob: Vec<u8>,
}
#[cfg(unix)]
fn node() -> Node {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("node");
    entropa_gate::keys::init(&dir).unwrap();
    let issuer = Probe::spawn();
    configure(
        &dir,
        &issuer.pubkey_hex(),
        AUD,
        &[("bob", Handle::BuilderAgent)],
    )
    .unwrap();
    set_revocations(&dir, &empty_revocations(&issuer, NOW)).unwrap();
    let bob = issue_a(
        &issuer,
        &Claims {
            token_id: format!("{:032x}", 2),
            subject: "bob".into(),
            tier: Tier::T1,
            corpora: vec![],
            actions: vec!["record:finding".into()],
            spend_cap: 0,
            rate_cap: 120,
            not_before: NOW - 60,
            expiry: NOW + 86_400,
            audience: AUD.into(),
            parent: None,
        },
    )
    .unwrap();
    Node { _t: t, dir, bob }
}
#[cfg(unix)]
fn finding(n: usize) -> String {
    format!(r#"{{"event":"finding","finding_id":"f-{n}","severity":"low","ts":{NOW}}}"#)
}
/// Record the findings `ids` while another writer holds the ledger, so that each waits in the outbox.
#[cfg(unix)]
fn queue(n: &Node, ids: impl Iterator<Item = usize>) {
    let _other = FileStore::open(&n.dir.join("work")).unwrap();
    for i in ids {
        let r = record_work(&n.dir, &n.bob, &finding(i), NOW);
        assert_eq!(r, Err(WorkError::Queued));
    }
}
#[cfg(unix)]
fn ids(dir: &Path) -> Vec<String> {
    let w = read_work(dir).unwrap();
    w.into_iter().map(|(_, m)| m.id.unwrap()).collect()
}
#[cfg(unix)]
fn names(r: impl Iterator<Item = usize>) -> Vec<String> {
    r.map(|i| format!("f-{i}")).collect()
}
#[cfg(unix)]
fn entries(d: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    v.sort();
    v
}
/// Drop the last line of a ledger file.
#[cfg(unix)]
fn drop_last_line(p: &Path) {
    let s = std::fs::read_to_string(p).unwrap();
    let cut = s.trim_end_matches('\n').rfind('\n').map_or(0, |i| i + 1);
    std::fs::write(p, &s[..cut]).unwrap();
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo1_a_record_that_works_off_the_queue_opens_the_ledger_once() {
    let n = node();
    record_work(&n.dir, &n.bob, &finding(0), NOW).unwrap();
    queue(&n, 1..=20);
    let before = writer_opens();
    let r = record_work(&n.dir, &n.bob, &finding(21), NOW).unwrap();
    let opens = writer_opens() - before;
    assert_eq!(
        (r.index, r.size),
        (21, 22),
        "the receipt names its own record"
    );
    assert_eq!(ids(&n.dir), names(0..=21));
    assert_eq!(outbox_pending(&n.dir), 0);
    assert!(verify_work(&n.dir).unwrap().starts_with("OK records=22 "));
    assert_eq!(opens, 1, "one call, one opening of the ledger");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo2_a_replay_opens_the_ledger_once_and_not_at_all_when_nothing_waits() {
    let n = node();
    let before = writer_opens();
    assert_eq!(replay_outbox(&n.dir, NOW), Ok(0));
    assert_eq!(writer_opens() - before, 0);
    assert!(
        !n.dir.join("work").exists(),
        "nothing waits, nothing is made"
    );
    queue(&n, 0..20);
    let before = writer_opens();
    assert_eq!(replay_outbox(&n.dir, NOW), Ok(20));
    let opens = writer_opens() - before;
    assert_eq!(ids(&n.dir), names(0..20));
    assert_eq!(opens, 1, "one call, one opening of the ledger");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo3_an_event_that_waits_twice_or_is_given_again_in_the_same_call_is_recorded_once() {
    let n = node();
    queue(&n, [1, 2, 1, 3, 2].into_iter());
    // the call's own event is one it has just worked off
    let r = record_work(&n.dir, &n.bob, &finding(3), NOW);
    assert_eq!(r, Err(WorkError::Refused("duplicate_event")));
    assert_eq!(ids(&n.dir), names(1..=3));
    assert_eq!(outbox_pending(&n.dir), 0);
    assert_eq!(entries(&n.dir.join("outbox/done")).len(), 5);
    assert!(verify_work(&n.dir).unwrap().starts_with("OK records=3 "));
}

/// The steps of writing one event, each a place where a stop can fall.
#[cfg(unix)]
const STEPS: [&str; 4] = ["cut record", "record", "cut checkpoint", "checkpoint"];

/// Put a node that has worked off three events back to the moment a stop at `step` of the second one leaves: the first in the
/// ledger, the second as far as `step` says, the second and third still in the outbox.
#[cfg(unix)]
fn stop_in_the_second(n: &Node, step: &str) {
    let done = entries(&n.dir.join("outbox/done"));
    for p in &done[1..] {
        std::fs::rename(p, n.dir.join("outbox").join(p.file_name().unwrap())).unwrap();
    }
    let keep = |file: &str, lines: usize, half: bool| {
        let p = n.dir.join("work").join(file);
        let all = std::fs::read_to_string(&p).unwrap();
        let l: Vec<&str> = all.split_inclusive('\n').collect();
        let mut o = l[..lines].concat();
        if half {
            o.push_str(&l[lines][..l[lines].len() / 2]);
        }
        std::fs::write(&p, o).unwrap();
    };
    let (records, checkpoints) = match step {
        "cut record" => ((1, true), (1, false)),
        "record" => ((2, false), (1, false)),
        "cut checkpoint" => ((2, false), (1, true)),
        _ => ((2, false), (2, false)),
    };
    keep("records.log", records.0, records.1);
    keep("checkpoints.log", checkpoints.0, checkpoints.1);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo4_a_stop_at_any_step_of_one_event_loses_no_event_and_records_none_twice() {
    // stopped once, and stopped again while the same event is worked off for the second time
    let once = STEPS.iter().map(|s| vec![*s]);
    let twice = STEPS.iter().flat_map(|a| STEPS.map(|b| vec![*a, b]));
    for stops in once.chain(twice) {
        let n = node();
        queue(&n, 1..=3);
        assert_eq!(replay_outbox(&n.dir, NOW), Ok(3));
        for step in &stops {
            stop_in_the_second(&n, step);
            let again = replay_outbox(&n.dir, NOW);
            assert!(again.is_ok(), "stopped after {stops:?}: {again:?}");
            assert_eq!(ids(&n.dir), names(1..=3), "stopped after {stops:?}");
        }
        record_work(&n.dir, &n.bob, &finding(4), NOW).unwrap();
        assert_eq!(ids(&n.dir), names(1..=4), "stopped after {stops:?}");
        assert_eq!(outbox_pending(&n.dir), 0, "stopped after {stops:?}");
        let v = verify_work(&n.dir);
        assert!(v.is_ok(), "stopped after {stops:?}: {v:?}");
    }
}

/// The answer to an event given again by its caller after a stop left its record without a checkpoint.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo5_an_event_given_again_after_a_stop_is_answered_as_a_duplicate() {
    let n = node();
    record_work(&n.dir, &n.bob, &finding(1), NOW).unwrap();
    record_work(&n.dir, &n.bob, &finding(2), NOW).unwrap();
    drop_last_line(&n.dir.join("work/checkpoints.log"));
    let again = || record_work(&n.dir, &n.bob, &finding(2), NOW);
    assert_eq!(again(), Err(WorkError::Refused("duplicate_event")));
    // the next append of another event sets the record aside, and then the event is recorded when it is given once more
    record_work(&n.dir, &n.bob, &finding(3), NOW).unwrap();
    assert_eq!(ids(&n.dir), ["f-1", "f-3"]);
    assert_eq!(again().map(|r| r.index), Ok(2));
}

/// A replay killed at seeded moments, again and again, until the queue is empty.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo6_a_replay_killed_at_any_moment_leaves_every_event_recorded_or_waiting() {
    let mut x: u64 = 0x0b0e_0001;
    let mut cut_short = 0;
    for round in 0..12 {
        let n = node();
        queue(&n, 0..40);
        for _ in 0..4 {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
                .args(["work", "replay", "--dir", n.dir.to_str().unwrap()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            std::thread::sleep(std::time::Duration::from_micros(
                2_000 + (x >> 33) % 150_000,
            ));
            c.kill().unwrap();
            c.wait().unwrap();
            let left = outbox_pending(&n.dir);
            cut_short += usize::from(left > 0 && left < 40);
            let done = entries(&n.dir.join("outbox/done")).len();
            assert_eq!(left + done, 40, "round {round}: an entry is gone");
            assert!(
                !n.dir.join("outbox/stuck").exists(),
                "round {round}: an entry was set aside"
            );
        }
        replay_outbox(&n.dir, NOW).unwrap();
        record_work(&n.dir, &n.bob, &finding(40), NOW).unwrap();
        assert_eq!(ids(&n.dir), names(0..=40), "round {round}");
        assert_eq!(outbox_pending(&n.dir), 0);
        verify_work(&n.dir).unwrap();
    }
    assert!(cut_short > 0, "no kill fell inside a replay");
}

/// A record that does not decode: an event found before it is known, any other is an error and keeps waiting.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo7_a_record_that_does_not_decode_stops_a_new_event_and_not_one_recorded_before_it() {
    let n = node();
    record_work(&n.dir, &n.bob, &finding(1), NOW).unwrap();
    let seed = std::fs::read_to_string(n.dir.join("platinum.key")).unwrap();
    let probe = Probe::from_signing_key_hex(seed.trim()).unwrap();
    entropa_nodecore::append_record_v2(&n.dir, "work", &probe, b"no record", NOW).unwrap();
    queue(&n, [1, 2].into_iter());
    let r = replay_outbox(&n.dir, NOW);
    assert!(matches!(r, Err(WorkError::Io(_))), "{r:?}");
    assert_eq!(
        outbox_pending(&n.dir),
        1,
        "the recorded one is moved, the new one waits"
    );
    let r = record_work(&n.dir, &n.bob, &finding(3), NOW);
    assert_eq!(r, Err(WorkError::Queued));
    assert_eq!(outbox_pending(&n.dir), 2);
}

/// An entry that can never be appended, in the middle of the queue, is set aside and the others are recorded in the same call.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo8_a_malformed_entry_in_the_middle_does_not_stop_the_call() {
    let n = node();
    queue(&n, 1..=3);
    std::fs::write(&entries(&n.dir.join("outbox"))[1], "{").unwrap();
    assert_eq!(replay_outbox(&n.dir, NOW), Ok(2));
    assert_eq!(ids(&n.dir), ["f-1", "f-3"]);
    assert_eq!(entries(&n.dir.join("outbox/stuck")).len(), 1);
}

/// Another writer that asks while the queue is worked off waits in the outbox, as it does while any other writer holds the ledger.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo9_events_given_while_a_queue_is_worked_off_are_all_recorded_once() {
    let n = node();
    queue(&n, 0..60);
    let dir = n.dir.clone();
    let bob = n.bob.clone();
    let other = std::thread::spawn(move || {
        for i in 60..90 {
            let r = record_work(&dir, &bob, &finding(i), NOW);
            assert!(matches!(r, Ok(_) | Err(WorkError::Queued)), "{r:?}");
        }
    });
    for i in 90..100 {
        let r = record_work(&n.dir, &n.bob, &finding(i), NOW);
        assert!(matches!(r, Ok(_) | Err(WorkError::Queued)), "{r:?}");
    }
    other.join().unwrap();
    replay_outbox(&n.dir, NOW).unwrap();
    let mut got = ids(&n.dir);
    got.sort_by_key(|i| i[2..].parse::<usize>().unwrap());
    assert_eq!(got, names(0..100));
    assert_eq!(outbox_pending(&n.dir), 0);
    verify_work(&n.dir).unwrap();
}

/// What an append sets aside is forgotten by the rest of the same call: an event only such a record held is recorded.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo10_an_event_whose_record_was_set_aside_earlier_in_the_call_is_recorded() {
    let n = node();
    record_work(&n.dir, &n.bob, &finding(1), NOW).unwrap();
    queue(&n, [2].into_iter());
    record_work(&n.dir, &n.bob, &finding(3), NOW).unwrap();
    // back to: 1 recorded, 3 written without its checkpoint, 2 waiting
    let recs = n.dir.join("work/records.log");
    let all = std::fs::read_to_string(&recs).unwrap();
    let l: Vec<&str> = all.split_inclusive('\n').collect();
    std::fs::write(&recs, [l[0], l[2]].concat()).unwrap();
    drop_last_line(&n.dir.join("work/checkpoints.log"));
    drop_last_line(&n.dir.join("work/checkpoints.log"));
    let done = entries(&n.dir.join("outbox/done"));
    std::fs::rename(
        &done[0],
        n.dir.join("outbox").join(done[0].file_name().unwrap()),
    )
    .unwrap();
    let r = record_work(&n.dir, &n.bob, &finding(3), NOW);
    assert_eq!(r.map(|r| (r.index, r.size)), Ok((2, 3)));
    assert_eq!(ids(&n.dir), names(1..=3));
    verify_work(&n.dir).unwrap();
}

/// A record that does not decode and has no checkpoint is set aside by the first append and stops none of the later ones.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo11_an_undecodable_record_without_a_checkpoint_stops_no_event_of_the_call() {
    let n = node();
    record_work(&n.dir, &n.bob, &finding(1), NOW).unwrap();
    let seed = std::fs::read_to_string(n.dir.join("platinum.key")).unwrap();
    let probe = Probe::from_signing_key_hex(seed.trim()).unwrap();
    entropa_nodecore::append_record_v2(&n.dir, "work", &probe, b"no record", NOW).unwrap();
    drop_last_line(&n.dir.join("work/checkpoints.log"));
    queue(&n, 2..=4);
    assert_eq!(replay_outbox(&n.dir, NOW), Ok(3));
    assert_eq!(ids(&n.dir), names(1..=4));
    verify_work(&n.dir).unwrap();
}

/// Leaves the ledger folder `l` with its records, two of them in each other's place when `swapped`, under one checkpoint of another key.
#[cfg(unix)]
fn under_a_checkpoint_of_another_key(l: &Path, swapped: bool) {
    let text = std::fs::read_to_string(l.join("records.log")).unwrap();
    let mut records: Vec<&str> = text.lines().collect();
    if swapped {
        records.swap(1, 2);
    }
    std::fs::write(l.join("records.log"), format!("{}\n", records.join("\n"))).unwrap();
    let mut log = entropa_core::transparency_log::TransparencyLog::new();
    for r in records {
        log.append(&hex::decode(r).unwrap());
    }
    let line = serde_json::to_string(&log.checkpoint(&Probe::spawn(), NOW)).unwrap();
    std::fs::write(l.join("checkpoints.log"), format!("{line}\n")).unwrap();
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo12_a_last_checkpoint_the_node_did_not_sign_stops_a_record_a_replay_and_a_decision() {
    const TITLE: &str = "A last checkpoint this node did not sign";
    let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    for swapped in [false, true] {
        let n = node();
        for i in 0..4 {
            record_work(&n.dir, &n.bob, &finding(i), NOW).unwrap();
            entropa_gate::node::record(&n.dir, decision).unwrap();
        }
        under_a_checkpoint_of_another_key(&n.dir.join("ledger"), swapped);
        under_a_checkpoint_of_another_key(&n.dir.join("work"), swapped);
        let read = |sub: &str| {
            let f = |name: &str| std::fs::read(n.dir.join(sub).join(name)).unwrap();
            (f("records.log"), f("checkpoints.log"))
        };
        let before = (read("work"), read("ledger"));

        let e = entropa_gate::node::record(&n.dir, decision).unwrap_err();
        assert!(format!("{e:?}").contains(TITLE), "{e:?}");
        // a new event, and one the ledger holds already: neither is judged by what this ledger says
        for i in [4, 1] {
            match record_work(&n.dir, &n.bob, &finding(i), NOW) {
                Err(WorkError::Io(m)) => assert!(m.contains(TITLE), "{m}"),
                other => panic!("event {i}: {other:?}"),
            }
        }
        assert_eq!(outbox_pending(&n.dir), 0);
        // events that wait, one of them held by the ledger already: all go on waiting
        queue(&n, [5, 2, 6].into_iter());
        match replay_outbox(&n.dir, NOW) {
            Err(WorkError::Io(m)) => assert!(m.contains(TITLE), "{m}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(outbox_pending(&n.dir), 3);
        // a new one waits behind them
        let r = record_work(&n.dir, &n.bob, &finding(7), NOW);
        assert_eq!(r, Err(WorkError::Queued));
        assert_eq!(outbox_pending(&n.dir), 4);
        assert_eq!((read("work"), read("ledger")), before);
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oo13_a_replay_at_a_ledger_that_takes_nothing_leaves_every_event_waiting() {
    let n = node();
    for i in 0..4 {
        record_work(&n.dir, &n.bob, &finding(i), NOW).unwrap();
    }
    queue(&n, 4..7);
    let (rec, cps) = (
        n.dir.join("work/records.log"),
        n.dir.join("work/checkpoints.log"),
    );
    let (r, c) = (
        std::fs::read_to_string(&rec).unwrap(),
        std::fs::read_to_string(&cps).unwrap(),
    );
    let first = c.split_inclusive('\n').next().unwrap();
    let cut = &r[..r.len() - 9];
    for (what, records, checkpoints, says) in [
        (
            "whole records too many",
            r.as_str(),
            first.to_string(),
            true,
        ),
        ("a cut record among them", cut, first.to_string(), true),
        (
            "a checkpoint of no sense",
            r.as_str(),
            "zz\n".to_string(),
            false,
        ),
    ] {
        std::fs::write(&rec, records).unwrap();
        std::fs::write(&cps, &checkpoints).unwrap();
        match replay_outbox(&n.dir, NOW) {
            Err(WorkError::Io(m)) if says => {
                assert!(m.contains("docs/RUNBOOK-FAILURES.md"), "{what}: {m}")
            }
            Err(WorkError::Queued) if !says => {}
            other => panic!("{what}: {other:?}"),
        }
        assert_eq!(outbox_pending(&n.dir), 3, "{what}");
        assert_eq!(std::fs::read_to_string(&rec).unwrap(), records, "{what}");
        assert_eq!(
            std::fs::read_to_string(&cps).unwrap(),
            checkpoints,
            "{what}"
        );
    }
    std::fs::write(&rec, &r).unwrap();
    std::fs::write(&cps, &c).unwrap();
    assert_eq!(replay_outbox(&n.dir, NOW), Ok(3));
    assert_eq!(ids(&n.dir), names(0..7));
}
