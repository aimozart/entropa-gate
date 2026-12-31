//! The approvals ledger after a stop. A stopped writer leaves at most one record without its checkpoint, or a last line cut short. The next
//! `work approve` puts that right before it looks at the new event: a waiting deny or consume, which only takes permission away, gets the
//! checkpoint it lacks; a waiting request or approve is set aside, and its sender sends it again; a cut checkpoint line, which is the
//! node's own, is moved aside. A cut record line, and whatever does not check, stays exactly as it is for a person to look at. Reading
//! never repairs. Fixed keys and synthetic data.
#![cfg(unix)] // Unix only: makes node keys, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod in_version_3;
use entropa_approvals::{
    check, encode, key_id, node_id, sign, ActionClass, Actor, AttestationPolicy, BlockReason,
    Directory, Event, GateDecision, ReasonCode, Role, MAX_SKEW_SECS,
};
use entropa_core::Probe;
use entropa_gate::work::{
    approvals_state, configure, read_approvals, record_approval, set_directory, WorkError,
};
use in_version_3::InVersion3;
use std::path::{Path, PathBuf};

const NOW: u64 = 1_800_000_000;
const KINDS: [&str; 4] = ["request", "approve", "deny", "consume"];

fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}
fn probe(n: u8) -> Probe {
    Probe::from_signing_key_hex(&hash(n)).unwrap()
}
struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    id: String,
    bob: Probe,
    human: Probe,
}
impl Node {
    fn new() -> Node {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("node");
        entropa_gate::keys::init(&dir).unwrap();
        configure(&dir, &Probe::spawn().pubkey_hex(), "work-node", &[]).unwrap();
        let (bob, human) = (probe(0xb1), probe(0xc1));
        let id = node_id(
            std::fs::read_to_string(dir.join("node.pub"))
                .unwrap()
                .trim(),
        );
        let n = Node {
            _t: t,
            dir,
            id,
            bob,
            human,
        };
        n.people(None);
        n
    }
    /// The directory: bob asks, the human decides; the human's key revoked from the log index `revoked`.
    fn people(&self, revoked: Option<usize>) {
        let mut d = Directory::new();
        for (k, role, may_approve, revoked_at) in [
            (&self.bob, Role::Ai, vec![], None),
            (&self.human, Role::Human, vec![ActionClass::Merge], revoked),
        ] {
            d.add(Actor {
                pubkey_hex: k.pubkey_hex(),
                role,
                may_approve,
                may_attest_for: vec![],
                revoked_at,
            });
        }
        set_directory(&self.dir, &d).unwrap();
    }
    fn ask(&self, subject: u8, at: u64) -> Event {
        let bob = key_id(&self.bob.pubkey_hex());
        Event::request_v3(
            &self.id,
            &bob,
            at,
            ActionClass::Merge,
            &hash(subject),
            "work",
            3600,
        )
    }
    /// The signed event of `kind` on the request `ask`.
    fn event(&self, kind: &str, ask: &Event, at: u64) -> String {
        let (bob, human) = (
            key_id(&self.bob.pubkey_hex()),
            key_id(&self.human.pubkey_hex()),
        );
        let id = &ask.request_id;
        let (k, e) = match kind {
            "request" => (&self.bob, ask.clone()),
            "approve" => (&self.human, Event::approve(&human, at, id, None, None).v3()),
            "deny" => (
                &self.human,
                Event::deny(&human, at, id, ReasonCode::NotAuthorised, None, None).v3(),
            ),
            _ => (&self.bob, Event::consume(&bob, at, id).v3()),
        };
        encode(&sign(k, &e).unwrap()).unwrap()
    }
    fn send(&self, event: &str, now: u64) -> Result<u64, WorkError> {
        record_approval(&self.dir, event, now)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("approvals").join(name)
    }
    /// Every file of the ledger but the lock, name and bytes.
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<_> = std::fs::read_dir(self.dir.join("approvals"))
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| !e.file_name().to_string_lossy().contains("lock"))
            .map(|e| {
                (
                    e.file_name().into_string().unwrap(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    }
    fn gate(&self, subject: u8, now: u64) -> GateDecision {
        let state = approvals_state(&self.dir, now).unwrap();
        assert_eq!(state.rejected, [], "a rejected record in the ledger");
        let none = AttestationPolicy {
            accepted_for: vec![],
        };
        check(&state, ActionClass::Merge, &hash(subject), now, &none)
    }
    /// The program itself, with `event` on its standard input.
    fn program(&self, before: &str, event: &str) -> std::process::Output {
        use std::io::Write;
        let mut c = std::process::Command::new("bash")
            .args([
                "-c",
                &format!("export LLVM_PROFILE_FILE=/dev/null; ulimit -c 0; {before} exec \"$0\" work approve --dir \"$1\""),
                env!("CARGO_BIN_EXE_entropa-gate"),
                self.dir.to_str().unwrap(),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let _ = c.stdin.take().unwrap().write_all(event.as_bytes());
        c.wait_with_output().unwrap()
    }
}
/// A ledger with what comes before an event of `kind` on subject 1, that event recorded as the last, and the event.
fn with_last(kind: &str) -> (Node, Event, String) {
    with_last_at(kind, NOW)
}
fn with_last_at(kind: &str, t: u64) -> (Node, Event, String) {
    let n = Node::new();
    let ask = n.ask(1, t);
    let before: &[&str] = match kind {
        "request" => &[],
        "approve" | "deny" => &["request"],
        _ => &["request", "approve"],
    };
    // one of another subject first, so there is always a checkpoint
    n.send(&n.event("request", &n.ask(9, t), t), t).unwrap();
    for k in before {
        n.send(&n.event(k, &ask, t + 1), t + 1).unwrap();
    }
    let e = n.event(kind, &ask, t + 2);
    n.send(&e, t + 2).unwrap();
    (n, ask, e)
}
/// Takes the last line of a file away but for its first `keep` bytes.
fn cut_last_line(p: &Path, keep: usize) {
    let b = std::fs::read(p).unwrap();
    let at = b[..b.len() - 1]
        .iter()
        .rposition(|c| *c == b'\n')
        .map_or(0, |i| i + 1);
    std::fs::write(p, &b[..at + keep]).unwrap();
}
fn last_line_len(p: &Path) -> usize {
    let b = std::fs::read(p).unwrap();
    b.split_inclusive(|c| *c == b'\n')
        .next_back()
        .unwrap()
        .len()
}
/// What the gate says on subject 1 when an event of `kind` is in force, and when it never came.
fn in_force(kind: &str) -> GateDecision {
    GateDecision::Blocked(match kind {
        "request" => BlockReason::Pending,
        "deny" => BlockReason::Denied,
        "consume" => BlockReason::AlreadyUsed,
        _ => unreachable!(),
    })
}
fn finished(kind: &str) -> bool {
    matches!(kind, "deny" | "consume")
}
/// The next event goes in, and the waiting event of `kind` was finished or set aside.
fn repaired(n: &Node, ask: &Event, kind: &str, event: &str, what: &str) {
    let events = read_approvals(&n.dir).map(|v| v.len());
    assert!(events.is_err(), "{what}: a read repaired it: {events:?}");
    let before = n.files();
    let waiting = {
        let text = std::fs::read_to_string(n.file("records.log")).unwrap();
        text.lines().last().unwrap().to_string()
    };
    let next = n.event("request", &n.ask(2, NOW + 3), NOW + 3);
    let r = n.send(&next, NOW + 3);
    assert!(r.is_ok(), "{what}: {r:?}");
    let aside = std::fs::read_to_string(n.file("records.log.uncovered-1"));
    let recorded = read_approvals(&n.dir).unwrap();
    if finished(kind) {
        assert!(aside.is_err(), "{what}: a {kind} was set aside");
        assert_eq!(n.gate(1, NOW + 3), in_force(kind), "{what}");
        assert_eq!(recorded.len(), records(&before), "{what}: one for one");
    } else {
        assert_eq!(aside.unwrap().trim(), waiting, "{what}: kept beside");
        assert_eq!(recorded.len(), records(&before) - 1, "{what}");
        // sent again it is recorded, now as the newest
        let again = n.send(event, NOW + 4);
        assert!(again.is_ok(), "{what}, sent again: {again:?}");
        match (kind, n.gate(1, NOW + 4)) {
            ("approve", GateDecision::Allowed { request_id, .. }) => {
                assert_eq!(request_id, ask.request_id);
            }
            ("request", d) => assert_eq!(d, in_force(kind), "{what}"),
            (_, d) => panic!("{what}: {d:?}"),
        }
    }
}
fn records(files: &[(String, Vec<u8>)]) -> usize {
    let f = files.iter().find(|(n, _)| n == "records.log").unwrap();
    // with the next event that `repaired` sends
    f.1.iter().filter(|b| **b == b'\n').count() + 1
}
/// Nothing is recorded and no byte changes, however often it is tried.
fn left_alone(n: &Node, what: &str, now: u64) {
    let before = n.files();
    for at in [now, now + 1] {
        let r = n.send(&n.event("request", &n.ask(3, at), at), at);
        assert!(matches!(r, Err(WorkError::Io(_))), "{what}: {r:?}");
    }
    let names = |f: &[(String, Vec<u8>)]| f.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    assert_eq!(names(&n.files()), names(&before), "{what}");
    assert!(n.files() == before, "{what}: the files changed");
    assert!(read_approvals(&n.dir).is_err(), "{what}: it is read");
}

#[test]
fn ar1_a_whole_record_without_its_checkpoint_is_finished_or_set_aside_by_its_kind() {
    for kind in KINDS {
        let (n, ask, e) = with_last(kind);
        cut_last_line(&n.file("checkpoints.log"), 0);
        repaired(&n, &ask, kind, &e, kind);
    }
}

#[test]
fn ar2_a_checkpoint_line_cut_anywhere_is_moved_aside_and_then_the_same() {
    for kind in KINDS {
        let len = last_line_len(&with_last(kind).0.file("checkpoints.log"));
        // without its newline the line is whole to the eye, and it is still not finished
        for keep in [1, 40, len / 2, len - 2, len - 1] {
            let (n, ask, e) = with_last(kind);
            cut_last_line(&n.file("checkpoints.log"), keep);
            repaired(&n, &ask, kind, &e, &format!("{kind}, {keep} of {len}"));
            let aside = std::fs::read(n.file("checkpoints.log.partial-1")).unwrap();
            assert_eq!(aside.len(), keep, "{kind}: the cut bytes are kept");
        }
    }
}
#[test]
fn ar3_a_cut_record_line_is_left_for_a_person() {
    for kind in KINDS {
        for keep in [1, 101, 4000] {
            let (n, _, _) = with_last(kind);
            cut_last_line(&n.file("checkpoints.log"), 0);
            cut_last_line(&n.file("records.log"), keep);
            left_alone(&n, &format!("{kind}, a record cut at {keep}"), NOW + 3);
        }
    }
}

/// Puts `payload` under `label` behind the last checkpoint.
fn waits(n: &Node, payload: &str, label: &str) {
    use std::io::Write;
    let r = entropa_core::transparency_log::encode_record(payload, Some(label)).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(n.file("records.log"))
        .unwrap();
    writeln!(f, "{}", hex::encode(r)).unwrap();
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ar4_a_waiting_record_that_does_not_check_is_left_for_a_person() {
    type Make = fn(&Node, &Event) -> (String, &'static str);
    let cases: [(&str, Make); 9] = [
        ("a deny with another signature", |n, ask| {
            let e = Event::deny(
                &key_id(&n.human.pubkey_hex()),
                NOW + 2,
                &ask.request_id,
                ReasonCode::NotAuthorised,
                None,
                None,
            );
            (
                encode(&sign(&n.bob, &e.v3()).unwrap()).unwrap(),
                "approval.deny",
            )
        }),
        ("a deny by somebody unknown", |_, ask| {
            let k = probe(0xd1);
            let e = Event::deny(
                &key_id(&k.pubkey_hex()),
                NOW + 2,
                &ask.request_id,
                ReasonCode::NotAuthorised,
                None,
                None,
            );
            (
                encode(&sign(&k, &e.v3()).unwrap()).unwrap(),
                "approval.deny",
            )
        }),
        ("a deny by the requester", |n, ask| {
            let e = Event::deny(
                &key_id(&n.bob.pubkey_hex()),
                NOW + 2,
                &ask.request_id,
                ReasonCode::NotAuthorised,
                None,
                None,
            );
            (
                encode(&sign(&n.bob, &e.v3()).unwrap()).unwrap(),
                "approval.deny",
            )
        }),
        ("a deny called a request", |n, ask| {
            (n.event("deny", ask, NOW + 2), "approval.request")
        }),
        ("a consume of what nobody approved", |n, ask| {
            (n.event("consume", ask, NOW + 2), "approval.consume")
        }),
        ("a consume by another than the requester", |n, ask| {
            let e = Event::consume(&key_id(&n.human.pubkey_hex()), NOW + 2, &ask.request_id);
            (
                encode(&sign(&n.human, &e.v3()).unwrap()).unwrap(),
                "approval.consume",
            )
        }),
        ("a deny of an unknown request", |n, _| {
            (n.event("deny", &n.ask(77, NOW), NOW + 2), "approval.deny")
        }),
        ("a request of the far future", |n, _| {
            let at = NOW + 1_000_000;
            (n.event("request", &n.ask(5, at), at), "approval.request")
        }),
        ("no approval event at all", |_, _| {
            ("{\"kind\":\"work.event\"}".into(), "work.event")
        }),
    ];
    for (what, make) in cases {
        let (n, ask, _) = with_last("request");
        let (payload, label) = make(&n, &ask);
        waits(&n, &payload, label);
        left_alone(&n, what, NOW + 3);
    }
}

#[test]
fn ar5_two_waiting_records_and_a_checkpoint_that_does_not_verify_are_left_for_a_person() {
    let (n, ask, _) = with_last("request");
    waits(&n, &n.event("approve", &ask, NOW + 2), "approval.approve");
    waits(&n, &n.event("consume", &ask, NOW + 2), "approval.consume");
    left_alone(&n, "two waiting", NOW + 3);

    // an earlier checkpoint with a damaged signature, and a cut line at the end: nothing is moved aside before all of it was looked at
    let (n, _, _) = with_last("deny");
    let p = n.file("checkpoints.log");
    let text = std::fs::read_to_string(&p).unwrap();
    let at = text.find("\"signature\":\"").unwrap() + 20;
    let other = if &text[at..=at] == "0" { "1" } else { "0" };
    std::fs::write(&p, format!("{}{other}{}", &text[..at], &text[at + 1..])).unwrap();
    cut_last_line(&p, 50);
    left_alone(&n, "a damaged signature before a cut line", NOW + 3);
}

#[test]
fn ar6_a_deny_is_finished_however_long_it_waited_and_a_new_event_must_still_be_in_time() {
    for (kind, late) in [("deny", 86_400), ("consume", 86_400 * 30)] {
        let (n, ask, _) = with_last(kind);
        cut_last_line(&n.file("checkpoints.log"), 0);
        let now = NOW + late;
        let old = n.event("deny", &ask, NOW + 3);
        assert_eq!(
            n.send(&old, now),
            Err(WorkError::Refused("time_too_old")),
            "a new event is judged as ever"
        );
        // and the repair was done before the new event was looked at
        assert_eq!(n.gate(1, NOW + 3), in_force(kind));
        n.send(&n.event("request", &n.ask(2, now), now), now)
            .unwrap();
    }
}

#[test]
fn ar7_the_same_event_sent_again_after_it_was_finished_changes_nothing() {
    for (kind, answer) in [("deny", "superseded"), ("consume", "bad_consume")] {
        let (n, _, e) = with_last(kind);
        cut_last_line(&n.file("checkpoints.log"), 0);
        for _ in 0..2 {
            assert_eq!(n.send(&e, NOW + 3), Err(WorkError::Refused(answer)));
            assert_eq!(n.gate(1, NOW + 3), in_force(kind));
        }
    }
    // a request or an approve sent again takes the place of the one that was set aside
    for kind in ["request", "approve"] {
        let (n, _, e) = with_last(kind);
        let was = read_approvals(&n.dir).unwrap().len() as u64;
        cut_last_line(&n.file("checkpoints.log"), 0);
        assert_eq!(n.send(&e, NOW + 3), Ok(was - 1), "{kind}");
        assert_eq!(read_approvals(&n.dir).unwrap().len() as u64, was);
    }
}

/// A key revoked since: from an index after the waiting record the event still counts and is finished; from its own index or before it would
/// be rejected in every replay, and a finished deny that does not count would open the request again. A person looks.
#[test]
fn ar8_a_signer_revoked_since_does_not_open_what_was_denied() {
    let (n, _, _) = with_last("deny");
    cut_last_line(&n.file("checkpoints.log"), 0);
    n.people(Some(3));
    n.send(&n.event("request", &n.ask(2, NOW + 3), NOW + 3), NOW + 3)
        .unwrap();
    assert_eq!(n.gate(1, NOW + 3), in_force("deny"));

    for at in [0, 2] {
        let (n, _, _) = with_last("deny");
        cut_last_line(&n.file("checkpoints.log"), 0);
        n.people(Some(at));
        left_alone(&n, &format!("revoked from {at}"), NOW + 3);
    }
}

/// The repair itself stopped at each of its steps, and then done again.
#[test]
fn ar9_a_repair_that_was_stopped_too_is_done_by_the_next_event() {
    for kind in KINDS {
        for keep in [0, 40, 5000] {
            let (n, ask, e) = with_last(kind);
            cut_last_line(&n.file("checkpoints.log"), keep);
            if finished(kind) {
                // the missing checkpoint was being written, and is cut as well
                let next = n.event("request", &n.ask(4, NOW + 3), NOW + 3);
                n.send(&next, NOW + 3).unwrap();
                cut_last_line(&n.file("checkpoints.log"), 0);
                cut_last_line(&n.file("records.log"), 0);
                cut_last_line(&n.file("checkpoints.log"), keep);
            }
            n.send(&n.event("request", &n.ask(2, NOW + 3), NOW + 3), NOW + 3)
                .unwrap();
            if finished(kind) {
                assert_eq!(n.gate(1, NOW + 3), in_force(kind), "{kind} {keep}");
            } else {
                assert_eq!(n.send(&e, NOW + 4).map(|_| ()), Ok(()), "{kind} {keep}");
            }
            // what the event did, once and for good; no record of the ledger is rejected
            match (kind, n.gate(1, NOW + 4)) {
                ("approve", GateDecision::Allowed { request_id, .. }) => {
                    assert_eq!(request_id, ask.request_id, "{keep}");
                }
                ("approve", d) => panic!("approve {keep}: {d:?}"),
                (_, d) => assert_eq!(d, in_force(kind), "{kind} {keep}"),
            }
        }
    }
}

fn clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The program killed at seeded moments: what was acknowledged is there, and a deny whose record was written counts after the next event.
#[test]
fn ar10_the_program_killed_at_any_moment_loses_no_acknowledged_event_and_no_deny() {
    let mut x: u64 = 0x0a11_0001;
    let mut cut_short = 0;
    let mut tries = 0;
    // on a quick machine 40 kills may all miss that moment: then 40 more
    while cut_short == 0 && tries < 15 {
        tries += 1;
        cut_short += forty_kills(&mut x);
    }
    println!("{cut_short} kills fell between a record and its checkpoint, in {tries} times 40");
    assert!(
        cut_short > 0,
        "no kill fell between a record and its checkpoint"
    );
}
fn forty_kills(x: &mut u64) -> usize {
    use std::io::Write;
    let mut cut_short = 0;
    let n = Node::new();
    let t = clock();
    n.send(&n.event("request", &n.ask(200, t), t), t).unwrap();
    for round in 0..40u8 {
        let ask = n.ask(round, t);
        n.send(&n.event("request", &ask, t), clock()).unwrap();
        *x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let len = || std::fs::metadata(n.file("records.log")).unwrap().len();
        let was = len();
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
            .args(["work", "approve", "--dir", n.dir.to_str().unwrap()])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deny = n.event("deny", &ask, t);
        let _ = c.stdin.take().unwrap().write_all(deny.as_bytes());
        if round % 2 == 0 {
            // as soon as the record is there: its checkpoint is written after it was made durable
            let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while len() == was && std::time::Instant::now() < end {
                std::hint::spin_loop();
            }
        }
        // the whole call takes longer as the ledger grows: spread over what it needs now
        let whole = 30_000 + u64::from(round) * 1_500;
        if round % 2 == 1 {
            std::thread::sleep(std::time::Duration::from_micros((*x >> 33) % whole));
        }
        c.kill().unwrap();
        let said = c.wait_with_output().unwrap().stdout;
        let text = std::fs::read_to_string(n.file("records.log")).unwrap();
        let written = text.ends_with('\n') && text.lines().any(|l| l.contains(&hex::encode(&deny)));
        if !text.ends_with('\n') {
            // a record cut in the middle is a person's; this test is about the others
            cut_last_line(&n.file("records.log"), 0);
        }
        cut_short += usize::from(written && read_approvals(&n.dir).is_err());
        n.send(&n.event("request", &n.ask(100 + round, t), t), clock())
            .unwrap();
        let denied = n.gate(round, t) == in_force("deny");
        assert_eq!(denied, written, "round {round}");
        assert!(
            !said.starts_with(b"recorded") || denied,
            "round {round}: it was acknowledged"
        );
    }
    cut_short
}

/// A disk that is full at each place: the file the write would pass the limit in is cut there, and with room again it goes on.
#[test]
fn ar11_a_full_disk_during_the_event_is_put_right_when_there_is_room() {
    let t = clock();
    let mut stopped = 0;
    for kind in ["approve", "deny"] {
        for blocks in 0..64 {
            let n = Node::new();
            let ask = n.ask(1, t);
            n.send(&n.event("request", &ask, t), t).unwrap();
            let e = n.event(kind, &ask, t);
            let limit = format!("export LLVM_PROFILE_FILE=/dev/null; ulimit -f {blocks};");
            let first = n.program(&limit, &e);
            let second = n.program(&limit, &e);
            if first.status.success() {
                break;
            }
            stopped += 1;
            assert!(!second.status.success(), "{kind} {blocks}: no room yet");
            let text = std::fs::read_to_string(n.file("records.log")).unwrap();
            let cut = !text.ends_with('\n');
            let written = !cut && text.contains(&hex::encode(&e));
            let r = n.send(&n.event("request", &n.ask(2, t), t), t);
            assert_eq!(r.is_err(), cut, "{kind} {blocks}: {r:?}");
            if !cut {
                // a deny whose record was whole counts; an approve never does before it is sent again
                let counts = kind == "deny" && written;
                let now = if counts { "deny" } else { "request" };
                assert_eq!(n.gate(1, t), in_force(now), "{kind} {blocks}");
                if !counts {
                    assert!(n.send(&e, t).is_ok(), "{kind} {blocks}: sent again");
                }
            }
        }
    }
    assert!(stopped > 20, "{stopped} stops");
}

/// And full while the repair is under way: tried again with no more room, then with room.
// Linux only: macOS holds the size limit of a process against the place of the open file, which is 0 for a file opened to append, and not
// against its end, so a limit there does not stop an append where a full disk would
#[cfg(target_os = "linux")]
#[test]
fn ar25_a_full_disk_during_the_repair_is_put_right_when_there_is_room() {
    let t = clock();
    let mut hit = std::collections::BTreeSet::new();
    for kind in KINDS {
        // a request is stopped while its side file is written: with more room its repair is done (see ar16)
        let more = if kind == "request" { 13 } else { 24 };
        for (keep, blocks) in [(0, 0), (5000, 0), (5000, 3), (0, 12), (5000, more)] {
            let (n, _, e) = with_last_at(kind, t - 9);
            cut_last_line(&n.file("checkpoints.log"), keep);
            let next = n.event("request", &n.ask(4, t), t);
            let waiting = std::fs::read_to_string(n.file("records.log")).unwrap();
            let waiting = waiting
                .split_inclusive('\n')
                .next_back()
                .unwrap()
                .to_string();
            for _ in 0..2 {
                let out = n.program(
                    &format!(
                        "trap '' XFSZ; export LLVM_PROFILE_FILE=/dev/null; ulimit -f {blocks};"
                    ),
                    &next,
                );
                assert!(!out.status.success(), "{kind} {keep} {blocks}: no room");
            }
            hit.insert((kind, stopped_at(&n, keep, &waiting, &next)));
            let whole = std::fs::read(n.file("records.log"))
                .unwrap()
                .ends_with(b"\n");
            assert!(
                whole,
                "{kind} {keep} {blocks}: the record was cut by its repair"
            );
            n.send(&n.event("request", &n.ask(2, t), t), t).unwrap();
            if finished(kind) {
                assert_eq!(n.gate(1, t), in_force(kind), "{keep} {blocks}");
            } else {
                assert!(n.send(&e, t).is_ok(), "{kind} {keep} {blocks}");
            }
        }
    }
    // a longer or shorter line may move the limit: then the sizes above are to be chosen anew
    let line = "the file for the cut line";
    let wanted = [
        ("approve", line),
        ("approve", "the file for the record"),
        ("approve", "the new record"),
        ("consume", line),
        ("consume", "the missing checkpoint"),
        ("deny", line),
        ("deny", "the missing checkpoint"),
        ("request", line),
        ("request", "the file for the record"),
    ];
    let missed: Vec<_> = wanted.iter().filter(|w| !hit.contains(*w)).collect();
    assert!(missed.is_empty(), "not hit: {missed:?}, hit: {hit:?}");
}
/// What the program was writing when it stopped, read from what stands in the files. `keep` bytes of the cut checkpoint line were there.
fn stopped_at(n: &Node, keep: usize, waiting: &str, next: &str) -> &'static str {
    let read = |f: &str| std::fs::read_to_string(n.file(f)).unwrap_or_default();
    let (records, checkpoints) = (read("records.log"), read("checkpoints.log"));
    let files = n.files();
    let partial = files.iter().find(|(f, _)| f.contains(".partial-"));
    let aside = files.iter().any(|(f, _)| f.contains(".uncovered-"));
    let lines = |t: &str| t.matches('\n').count();
    if keep > 0 && partial.is_none_or(|(_, b)| b.len() < keep) {
        "the file for the cut line"
    } else if records.ends_with(waiting) && aside {
        "the file for the record"
    } else if records.ends_with(waiting) && lines(&checkpoints) < lines(&records) {
        "the missing checkpoint"
    } else if records.contains(&hex::encode(next)) && records.ends_with('\n') {
        "the new checkpoint"
    } else {
        "the new record"
    }
}

/// Two programs with the same decision, or with opposite ones, at the same moment: one is recorded and the other refused.
#[test]
fn ar12_two_at_once_are_judged_one_after_the_other() {
    for (a, b) in [("approve", "approve"), ("approve", "deny")] {
        for round in 0..10u8 {
            let n = Node::new();
            let ask = n.ask(round, NOW);
            n.send(&n.event("request", &ask, NOW), NOW).unwrap();
            let events = [n.event(a, &ask, NOW + 1), n.event(b, &ask, NOW + 2)];
            let gate = std::sync::Barrier::new(2);
            let said: Vec<_> = std::thread::scope(|s| {
                let runs = events.each_ref().map(|e| {
                    let (n, gate) = (&n, &gate);
                    s.spawn(move || {
                        gate.wait();
                        n.send(e, NOW + 2)
                    })
                });
                runs.into_iter().map(|r| r.join().unwrap()).collect()
            });
            let taken = said.iter().filter(|r| r.is_ok()).count();
            assert!(taken <= 1, "round {round}: {said:?}");
            // nothing in the ledger that every replay would reject
            n.gate(round, NOW + 2);
            assert_eq!(read_approvals(&n.dir).unwrap().len(), 1 + taken);
        }
    }
}

#[test]
fn ar13_a_refused_event_starts_no_ledger_and_reads_say_what_repairs() {
    let n = Node::new();
    let unknown = n.event("deny", &n.ask(1, NOW), NOW);
    assert_eq!(
        n.send(&unknown, NOW),
        Err(WorkError::Refused("no_such_request"))
    );
    assert!(!n.dir.join("approvals").exists());

    for keep in [0, 60] {
        let (n, _, _) = with_last("deny");
        cut_last_line(&n.file("checkpoints.log"), keep);
        let e = read_approvals(&n.dir).unwrap_err().to_string();
        assert!(e.contains("the next `work approve`"), "{keep}: {e}");
    }
    let (n, _, _) = with_last("deny");
    cut_last_line(&n.file("records.log"), 60);
    let e = read_approvals(&n.dir).unwrap_err().to_string();
    assert!(!e.contains("the next `work approve`"), "{e}");
    assert!(e.contains("docs/RUNBOOK-APPROVALS.md"), "{e}");
}

#[test]
fn ar14_what_was_repaired_is_said_on_standard_error() {
    let t = clock();
    for (kind, keep, says) in [
        (
            "deny",
            0,
            "a deny that a stop left without its checkpoint is finished",
        ),
        (
            "approve",
            0,
            "an approve that a stop left without its checkpoint is set aside",
        ),
        (
            "approve",
            30,
            "dropped a partial last line of checkpoints.log",
        ),
    ] {
        let n = Node::new();
        let ask = n.ask(1, t);
        n.send(&n.event("request", &ask, t), t).unwrap();
        n.send(&n.event(kind, &ask, t), t).unwrap();
        cut_last_line(&n.file("checkpoints.log"), keep);
        let out = n.program("", &n.event("request", &n.ask(2, t), t));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert!(err.contains(says), "{kind} {keep}: {err}");
        assert!(!err.contains(&hash(1)), "nothing of the event is shown");
    }
}

/// The first event a ledger ever got, stopped before or in its checkpoint.
#[test]
fn ar15_a_ledger_stopped_at_its_first_event_begins_again() {
    for cut in [None, Some(0), Some(70)] {
        let n = Node::new();
        let e = n.event("request", &n.ask(1, NOW), NOW);
        n.send(&e, NOW).unwrap();
        let p = n.file("checkpoints.log");
        match cut {
            None => std::fs::rename(&p, n.dir.join("away")).unwrap(),
            Some(keep) => cut_last_line(&p, keep),
        }
        assert_eq!(n.send(&e, NOW), Ok(0), "{cut:?}");
        assert_eq!(n.gate(1, NOW), in_force("request"), "{cut:?}");
    }
}

/// Room for the repair and not for the new event: the repair is done and stays done, and the new event's cut record is a person's.
// Linux only: see ar25
#[cfg(target_os = "linux")]
#[test]
fn ar16_a_disk_that_is_full_after_the_repair_leaves_a_cut_new_record_and_loses_nothing() {
    let t = clock();
    let (n, _, _) = with_last_at("request", t - 9);
    cut_last_line(&n.file("checkpoints.log"), 5000);
    let read = |f: &str| std::fs::read(n.file(f)).unwrap();
    let was = read("records.log");
    let covered = was.iter().position(|b| *b == b'\n').unwrap() + 1;
    let next = n.event("request", &n.ask(4, t), t);
    let out = n.program(
        "trap '' XFSZ; export LLVM_PROFILE_FILE=/dev/null; ulimit -f 24;",
        &next,
    );
    assert!(!out.status.success(), "no room for the new record");
    assert_eq!(read("records.log.uncovered-1"), was[covered..]);
    assert_eq!(read("checkpoints.log.partial-1").len(), 5000);
    let now = read("records.log");
    assert!(now.starts_with(&was[..covered]), "what was recorded stays");
    let cut = String::from_utf8(now[covered..].to_vec()).unwrap();
    let record = entropa_core::transparency_log::encode_record(&next, Some("approval.request"));
    let whole = hex::encode(record.unwrap());
    assert!(cut.len() > 1 && cut.len() < whole.len() && whole.starts_with(&cut));
    left_alone(&n, "the new record is cut", t);
    let e = format!("{:?}", n.send(&next, t));
    for says in [
        "the approvals ledger does not match its checkpoints or is malformed",
        "docs/RUNBOOK-APPROVALS.md",
    ] {
        assert!(e.contains(says), "{e}");
    }
}

/// A waiting record that this node would not record: a request for another node, and a deny on a human's word for a class in which only
/// the human's own key counts. The replay takes both; the node does not, so a person looks.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ar17_a_waiting_record_this_node_would_not_record_is_left_for_a_person() {
    let (n, _, _) = with_last("request");
    let bob = key_id(&n.bob.pubkey_hex());
    let other = Event::request_v3(
        &node_id(&probe(0xe1).pubkey_hex()),
        &bob,
        NOW + 2,
        ActionClass::Merge,
        &hash(5),
        "work",
        3600,
    );
    let e = encode(&sign(&n.bob, &other).unwrap()).unwrap();
    waits(&n, &e, "approval.request");
    left_alone(&n, "a request for another node", NOW + 3);

    let n = Node::new();
    let mut d = Directory::new();
    let human = d.add_keyless_human("principal");
    d.actors.get_mut(&human).unwrap().may_approve = vec![ActionClass::Spend, ActionClass::Merge];
    for (k, may_attest_for) in [(&n.bob, vec![]), (&n.human, vec![human.clone()])] {
        d.add(Actor {
            pubkey_hex: k.pubkey_hex(),
            role: Role::Ai,
            may_approve: vec![],
            may_attest_for,
            revoked_at: None,
        });
    }
    set_directory(&n.dir, &d).unwrap();
    let bob = key_id(&n.bob.pubkey_hex());
    for (class, left) in [(ActionClass::Merge, false), (ActionClass::Spend, true)] {
        let ask = Event::request_v3(&n.id, &bob, NOW, class, &hash(6), "work", 3600);
        n.send(&n.event("request", &ask, NOW), NOW).unwrap();
        let by = key_id(&n.human.pubkey_hex());
        let deny = Event::deny(
            &by,
            NOW + 1,
            &ask.request_id,
            ReasonCode::TooRisky,
            Some(&human),
            None,
        );
        let e = encode(&sign(&n.human, &deny.v3()).unwrap()).unwrap();
        waits(&n, &e, "approval.deny");
        if left {
            left_alone(&n, "a deny on a human's word", NOW + 3);
        } else {
            let next = n.event("request", &n.ask(7, NOW + 3), NOW + 3);
            n.send(&next, NOW + 3).unwrap();
        }
    }
}

/// The stopped writer may not have made its record durable: that is done before the checkpoint is signed over it, or a loss of power
/// could leave a checkpoint without its record.
// Unix only: a file is made read-only by its permission bits
#[cfg(unix)]
#[test]
fn ar18_a_record_is_made_durable_before_its_checkpoint_is_added() {
    use entropa_ledger::durable::seam::data_syncs;
    let syncs = |n: &Node, at: u64| {
        let before = data_syncs();
        n.send(&n.event("request", &n.ask(2, at), at), at).unwrap();
        data_syncs() - before
    };
    let (n, _, _) = with_last("deny");
    let of_an_append = syncs(&n, NOW + 3);
    let (n, _, _) = with_last("deny");
    cut_last_line(&n.file("checkpoints.log"), 0);
    // the waiting record, and then its checkpoint
    assert_eq!(syncs(&n, NOW + 3), of_an_append + 2);

    // the order: where the checkpoint cannot be written, the record was made durable already
    use std::os::unix::fs::PermissionsExt;
    let (n, _, _) = with_last("deny");
    let p = n.file("checkpoints.log");
    cut_last_line(&p, 0);
    let before = n.files();
    let mode = |m| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o400);
    let was = data_syncs();
    let r = n.send(&n.event("request", &n.ask(2, NOW + 3), NOW + 3), NOW + 3);
    let made = data_syncs() - was;
    mode(0o600);
    assert!(r.is_err(), "run as a user whom permissions bind: {r:?}");
    assert_eq!(n.files(), before, "nothing was written");
    assert_eq!(made, 1, "the record's sync comes first");
}

/// The same request twice at the same moment.
#[test]
fn ar19_the_same_request_twice_at_once_is_recorded_once() {
    for round in 0..10u8 {
        let n = Node::new();
        let e = n.event("request", &n.ask(round, NOW), NOW);
        let gate = std::sync::Barrier::new(2);
        let said: Vec<_> = std::thread::scope(|s| {
            let runs = [0, 1].map(|_| {
                s.spawn(|| {
                    gate.wait();
                    n.send(&e, NOW)
                })
            });
            runs.into_iter().map(|r| r.join().unwrap()).collect()
        });
        let taken = said.iter().filter(|r| r.is_ok()).count();
        assert!(taken <= 1, "round {round}: {said:?}");
        if taken == 1 {
            assert_eq!(read_approvals(&n.dir).unwrap().len(), 1, "{said:?}");
        }
        let again = n.send(&e, NOW);
        assert_eq!(again.is_ok(), taken == 0, "{said:?}, then {again:?}");
    }
}

/// A cut checkpoint line after a checkpoint of every record: a read names the way out, and the next event moves the line aside.
#[test]
fn ar20_a_cut_checkpoint_line_with_no_waiting_record_is_moved_aside() {
    use std::io::Write;
    let (n, _, _) = with_last("deny");
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(n.file("checkpoints.log"))
        .unwrap();
    f.write_all(b"{\"alg\":").unwrap();
    let e = format!("{:?}", read_approvals(&n.dir));
    assert!(e.contains("the next `work approve`"), "{e}");
    n.send(&n.event("request", &n.ask(2, NOW + 3), NOW + 3), NOW + 3)
        .unwrap();
    assert_eq!(
        std::fs::read(n.file("checkpoints.log.partial-1")).unwrap(),
        b"{\"alg\":"
    );
    assert_eq!(n.gate(1, NOW + 3), in_force("deny"));
}

/// A waiting record that does not check, and a cut checkpoint line behind it: the line is not moved aside before the record was looked at.
#[test]
fn ar21_nothing_is_moved_aside_when_the_waiting_record_does_not_check() {
    let (n, ask, _) = with_last("request");
    let by = key_id(&n.human.pubkey_hex());
    let deny = Event::deny(
        &by,
        NOW + 2,
        &ask.request_id,
        ReasonCode::TooRisky,
        None,
        None,
    );
    let forged = encode(&sign(&n.bob, &deny.v3()).unwrap()).unwrap();
    waits(&n, &forged, "approval.deny");
    let p = n.file("checkpoints.log");
    let mut text = std::fs::read_to_string(&p).unwrap();
    text.push_str("{\"alg\":");
    std::fs::write(&p, text).unwrap();
    left_alone(&n, "a forged deny and a cut line", NOW + 3);
}

/// What a read says of a waiting event is what the next `work approve` then does: with this node's clock set back behind the event,
/// nothing is promised; a read that is given no clock says on what it depends.
#[test]
fn ar22_a_read_promises_no_repair_that_the_next_event_would_not_make() {
    let person = "a person has to look";
    let promised = "the next `work approve` puts";
    for kind in KINDS {
        let (n, _, _) = with_last(kind);
        cut_last_line(&n.file("checkpoints.log"), 0);
        let says = |now: u64| match approvals_state(&n.dir, now) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{kind}: it is read"),
        };
        let back = NOW - 2 * MAX_SKEW_SECS;
        let e = says(back);
        assert!(e.contains(person) && !e.contains(promised), "{kind}: {e}");
        left_alone(&n, kind, back);
        let e = read_approvals(&n.dir).unwrap_err().to_string();
        assert!(
            e.contains(promised) && e.contains("unless this node's clock is behind"),
            "{kind}: {e}"
        );
        let e = says(NOW + 3);
        assert!(e.contains(promised) && !e.contains("unless"), "{kind}: {e}");
        let next = n.event("request", &n.ask(2, NOW + 3), NOW + 3);
        assert!(n.send(&next, NOW + 3).is_ok(), "{kind}");
    }
}

/// The states that a stopped repair of a request or an approve leaves: its bytes are being copied, or are copied whole, and the record is
/// still in the ledger. The next event does it again, into a new file; what the stopped one wrote stays as it is.
#[test]
fn ar23_a_repair_stopped_before_the_record_was_dropped_is_done_again_beside_what_it_left() {
    for kind in ["request", "approve"] {
        for part in [0, 1, 700, usize::MAX] {
            for keep in [0, 40] {
                let what = format!("{kind}, {part} bytes copied, {keep} of the checkpoint");
                let (n, ask, e) = with_last(kind);
                cut_last_line(&n.file("checkpoints.log"), keep);
                let text = std::fs::read_to_string(n.file("records.log")).unwrap();
                let waiting = text.split_inclusive('\n').next_back().unwrap().to_string();
                let copied = waiting[..part.min(waiting.len())].to_string();
                std::fs::write(n.file("records.log.uncovered-1"), &copied).unwrap();
                assert!(read_approvals(&n.dir).is_err(), "{what}: it is read");

                let next = n.event("request", &n.ask(2, NOW + 3), NOW + 3);
                assert!(n.send(&next, NOW + 3).is_ok(), "{what}");
                let read = |f: &str| std::fs::read_to_string(n.file(f)).unwrap();
                assert_eq!(read("records.log.uncovered-1"), copied, "{what}");
                assert_eq!(
                    read("records.log.uncovered-2"),
                    waiting,
                    "{what}: kept whole"
                );
                assert!(!read("records.log").contains(waiting.trim_end()), "{what}");
                // the only other request is for another subject
                let never = if kind == "request" {
                    BlockReason::SubjectMismatch
                } else {
                    BlockReason::Pending
                };
                assert_eq!(n.gate(1, NOW + 3), GateDecision::Blocked(never), "{what}");
                // the next event is in the ledger, and the one set aside goes in when it is sent again
                assert_eq!(n.gate(2, NOW + 3), in_force("request"), "{what}");
                assert!(n.send(&e, NOW + 4).is_ok(), "{what}: sent again");
                match (kind, n.gate(1, NOW + 4)) {
                    ("approve", GateDecision::Allowed { request_id, .. }) => {
                        assert_eq!(request_id, ask.request_id, "{what}");
                    }
                    ("approve", d) => panic!("{what}: {d:?}"),
                    (_, d) => assert_eq!(d, in_force(kind), "{what}"),
                }
            }
        }
    }
}

/// The program that repairs is the one that is killed, for every kind of the waiting event. What stands in the files says
/// what it was writing: the kill fell inside the repair when that was not yet the event given to it.
/// The repair of a waiting deny or consume is one line and one sync: a stop in it leaves what a stop before it leaves. For those two only a stop
/// that left the cut checkpoint line moved aside is counted as one inside the repair.
#[test]
fn ar24_the_program_killed_during_the_repair_loses_nothing_and_the_next_event_ends_it() {
    let mut x: u64 = 0x0a24_0001;
    for (i, kind) in KINDS.into_iter().enumerate() {
        let (mut inside, mut tries) = (0, 0);
        let mut hit = std::collections::BTreeMap::new();
        while tries < 20 || (inside == 0 && tries < 300) {
            tries += 1;
            let at = killed_repair(&mut x, kind, tries + i);
            inside += usize::from(!at.starts_with("the new") && at != NOT_TOLD);
            *hit.entry(at).or_insert(0) += 1;
        }
        println!("{kind}: {tries} kills fell on {hit:?}");
        assert!(inside > 0, "{kind}: no kill inside the repair");
    }
}
const NOT_TOLD: &str = "before the repair or in it";
fn killed_repair(x: &mut u64, kind: &str, round: usize) -> &'static str {
    use std::io::Write;
    let t = clock();
    let (n, ask, e) = with_last_at(kind, t - 9);
    let keep = if round.is_multiple_of(2) { 0 } else { 40 };
    cut_last_line(&n.file("checkpoints.log"), keep);
    let old = std::fs::read_to_string(n.file("records.log")).unwrap();
    let waiting = old.split_inclusive('\n').next_back().unwrap().to_string();
    let next = n.event("request", &n.ask(2, t), t);
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(["work", "approve", "--dir", n.dir.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(next.as_bytes());
    *x = x
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    // from the moment the first file changes, a little later each time
    let sizes = || {
        let dir = std::fs::read_dir(n.dir.join("approvals")).unwrap();
        let mut v: Vec<_> = dir
            .filter_map(|e| e.ok())
            .filter(|e| !e.file_name().to_string_lossy().contains("lock"))
            .filter_map(|e| Some((e.file_name(), e.metadata().ok()?.len())))
            .collect();
        v.sort();
        v
    };
    let was = sizes();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while sizes() == was && std::time::Instant::now() < end {
        std::hint::spin_loop();
    }
    std::thread::sleep(std::time::Duration::from_micros((*x >> 33) % 6_000));
    c.kill().unwrap();
    let said = c.wait_with_output().unwrap().stdout;
    let what = format!("{kind}, round {round}");

    let now = std::fs::read_to_string(n.file("records.log")).unwrap();
    // the waiting record is in the ledger or in a file beside it, whole
    let kept = n.files().iter().any(|(f, b)| {
        f.starts_with("records.log") && String::from_utf8_lossy(b).contains(&waiting)
    });
    assert!(kept, "{what}: the waiting record is lost");
    let begun = n.files().iter().any(|(f, _)| f.contains(".partial-"));
    let at = match stopped_at(&n, keep, &waiting, &next) {
        a if a.starts_with("the new") || !finished(kind) || begun => a,
        _ => NOT_TOLD,
    };
    let recorded = now.contains(&hex::encode(&next)) && now.ends_with('\n');
    if !now.ends_with('\n') {
        // the new record was being written: a cut record line is a person's, and this test is about the others
        cut_last_line(&n.file("records.log"), 0);
    }
    assert!(
        !said.starts_with(b"recorded") || recorded,
        "{what}: acknowledged"
    );
    let after = n.event("request", &n.ask(3, t), t);
    assert!(n.send(&after, clock()).is_ok(), "{what}");
    if finished(kind) {
        assert_eq!(n.gate(1, t), in_force(kind), "{what}");
    } else {
        let gate = n.gate(1, t);
        assert!(matches!(gate, GateDecision::Blocked(_)), "{what}: {gate:?}");
        assert!(n.send(&e, clock()).is_ok(), "{what}: sent again");
    }
    match n.gate(1, clock()) {
        GateDecision::Allowed { request_id, .. } => {
            assert!(kind == "approve" && request_id == ask.request_id, "{what}");
        }
        d => assert_eq!(d, in_force(kind), "{what}"),
    }
    at
}

/// The lines of a file of the ledger, each with its newline.
fn lines(p: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(p).unwrap();
    text.split_inclusive('\n').map(str::to_string).collect()
}
fn add(p: &Path, line: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
    f.write_all(line.as_bytes()).unwrap();
}
fn a_little_later() {
    std::thread::sleep(std::time::Duration::from_millis(40));
}

#[test]
fn ar26_a_read_beside_a_writer_waits_for_the_checkpoint_that_is_on_its_way() {
    for kind in KINDS {
        let (n, ask, _) = with_last(kind);
        let whole = n.files();
        let cp = n.file("checkpoints.log");
        let last = lines(&cp).pop().unwrap();
        cut_last_line(&cp, 0);
        std::thread::scope(|s| {
            s.spawn(|| {
                a_little_later();
                add(&cp, &last);
            });
            match (kind, n.gate(1, NOW + 3)) {
                ("approve", GateDecision::Allowed { request_id, .. }) => {
                    assert_eq!(request_id, ask.request_id);
                }
                ("approve", d) => panic!("{d:?}"),
                (_, d) => assert_eq!(d, in_force(kind), "{kind}"),
            }
        });
        assert!(n.files() == whole, "{kind}: a read changed the ledger");
    }
}

/// The denial is written while the request still lacks its checkpoint.
#[test]
fn ar27_a_denial_that_arrives_during_the_looks_counts() {
    let (n, ask, _) = with_last("request");
    n.send(&n.event("deny", &ask, NOW + 3), NOW + 3).unwrap();
    let (rec, cp) = (n.file("records.log"), n.file("checkpoints.log"));
    let (r, c) = (lines(&rec), lines(&cp));
    std::fs::write(&rec, r[..2].concat()).unwrap();
    std::fs::write(&cp, c[..1].concat()).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| {
            a_little_later();
            // at no moment does a checkpoint cover the request and every record
            add(&rec, &r[2]);
            add(&cp, &c[1]);
            a_little_later();
            add(&cp, &c[2]);
        });
        assert_eq!(n.gate(1, NOW + 4), in_force("deny"));
    });
}

/// Every look meets a record without its checkpoint: refused as before, and never answered from the part that has one.
#[test]
fn ar28_a_ledger_that_is_never_whole_is_refused_and_not_read_in_part() {
    let n = Node::new();
    for i in 0..40 {
        n.send(&n.event("request", &n.ask(i, NOW), NOW), NOW)
            .unwrap();
    }
    let (rec, cp) = (n.file("records.log"), n.file("checkpoints.log"));
    let (r, c) = (lines(&rec), lines(&cp));
    std::fs::write(&rec, r[..3].concat()).unwrap();
    std::fs::write(&cp, c[..2].concat()).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 3..40 {
                a_little_later();
                add(&rec, &r[i]);
                add(&cp, &c[i - 1]);
            }
        });
        let e = approvals_state(&n.dir, NOW).unwrap_err().to_string();
        assert!(e.contains("does not cover every record"), "{e}");
    });
}

/// What a checkpoint counted at one look is gone at the next: an older ledger, or none, was put in its place, and a use or a denial that
/// stood in it is not passed over.
#[test]
fn ar29_a_ledger_that_is_changed_for_an_older_one_during_the_looks_is_refused() {
    for older in [true, false] {
        let (n, ask, _) = with_last("approve");
        n.send(&n.event("consume", &ask, NOW + 3), NOW + 3).unwrap();
        n.send(&n.event("request", &n.ask(2, NOW + 3), NOW + 3), NOW + 3)
            .unwrap();
        let (at, other) = (n.dir.join("approvals"), n.dir.join("older"));
        std::fs::create_dir(&other).unwrap();
        for f in ["records.log", "checkpoints.log"] {
            std::fs::write(other.join(f), lines(&at.join(f))[..3].concat()).unwrap();
        }
        cut_last_line(&n.file("checkpoints.log"), 0);
        std::thread::scope(|s| {
            s.spawn(|| {
                a_little_later();
                std::fs::rename(&at, n.dir.join("moved-away")).unwrap();
                if older {
                    std::fs::rename(&other, &at).unwrap();
                }
            });
            let seen = approvals_state(&n.dir, NOW + 4);
            assert!(seen.is_err(), "{older}: {seen:?}");
        });
    }
}

/// The use of an approval is written while the approval still lacks its checkpoint: it is not open any more.
#[test]
fn ar30_a_use_that_arrives_during_the_looks_counts() {
    let (n, ask, _) = with_last("approve");
    n.send(&n.event("consume", &ask, NOW + 3), NOW + 3).unwrap();
    let (rec, cp) = (n.file("records.log"), n.file("checkpoints.log"));
    let (r, c) = (lines(&rec), lines(&cp));
    std::fs::write(&rec, r[..3].concat()).unwrap();
    std::fs::write(&cp, c[..2].concat()).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| {
            a_little_later();
            // at no moment does a checkpoint cover the approval and every record
            add(&rec, &r[3]);
            add(&cp, &c[2]);
            a_little_later();
            add(&cp, &c[3]);
        });
        assert_eq!(n.gate(1, NOW + 4), in_force("consume"));
    });
}

/// An approval, dated `at`, of subject 1 and three requests after it, taken back to where the approval has no checkpoint. What is returned writes the rest
/// in steps of 300 ms, and at no moment before the last one does a checkpoint cover every record.
fn slowly(at: u64) -> (Node, impl FnOnce()) {
    let (n, _, _) = with_last_at("approve", at);
    for i in 2..5 {
        n.send(&n.event("request", &n.ask(i, at + 3), at + 3), at + 3)
            .unwrap();
    }
    let (rec, cp) = (n.file("records.log"), n.file("checkpoints.log"));
    let (r, c) = (lines(&rec), lines(&cp));
    std::fs::write(&rec, r[..3].concat()).unwrap();
    std::fs::write(&cp, c[..2].concat()).unwrap();
    let writes = move || {
        for i in 3..6 {
            std::thread::sleep(std::time::Duration::from_millis(300));
            add(&rec, &r[i]);
            add(&cp, &c[i - 1]);
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        add(&cp, &c[5]);
    };
    (n, writes)
}

/// What a person is shown is of the moment at which the ledger was whole, not of the one at which the first look began.
#[test]
fn ar31_an_approval_that_runs_out_during_the_looks_is_not_shown_as_open() {
    let last_second = clock() + 2;
    let (n, writes) = slowly(last_second - 3600);
    while clock() < last_second {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let shown = std::thread::scope(|s| {
        s.spawn(writes);
        std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
            .args(["work", "request", "--dir", n.dir.to_str().unwrap()])
            .output()
            .unwrap()
    });
    assert!(shown.status.success(), "{shown:?}");
    let text = String::from_utf8(shown.stdout).unwrap();
    assert!(!text.contains("approved by"), "{text}");
}

#[test]
fn ar32_an_approver_who_is_revoked_during_the_looks_opens_nothing() {
    let (n, writes) = slowly(NOW);
    std::thread::scope(|s| {
        s.spawn(writes);
        s.spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(200));
            n.people(Some(100));
        });
        let said = n.gate(1, NOW + 4);
        assert_eq!(said, GateDecision::Blocked(BlockReason::ApproverRevoked));
    });
}

/// Another ledger of the same node, with as many records: it is not the one that was looked at first.
#[test]
fn ar33_a_ledger_that_is_changed_for_another_one_during_the_looks_is_refused() {
    let (n, _, _) = with_last("consume");
    let (at, other, away) = (
        n.dir.join("approvals"),
        n.dir.join("other"),
        n.dir.join("moved-away"),
    );
    std::fs::rename(&at, &away).unwrap();
    for i in 11..15 {
        n.send(&n.event("request", &n.ask(i, NOW), NOW), NOW)
            .unwrap();
    }
    std::fs::rename(&at, &other).unwrap();
    std::fs::rename(&away, &at).unwrap();
    cut_last_line(&n.file("checkpoints.log"), 0);
    std::thread::scope(|s| {
        s.spawn(|| {
            a_little_later();
            std::fs::rename(&at, &away).unwrap();
            std::fs::rename(&other, &at).unwrap();
        });
        let e = approvals_state(&n.dir, NOW + 4).unwrap_err().to_string();
        assert!(e.contains("no longer there"), "{e}");
        assert!(e.contains("a person has to look"), "{e}");
    });
    // at rest it is a whole ledger
    assert_eq!(read_approvals(&n.dir).unwrap().len(), 4);
}

/// Takes the ledger of `n` back to records `there` with the first `counted` checkpoints, exchanges the files that are given while a read
/// waits, and gives what that read says.
fn exchanged(n: &Node, there: &str, counted: usize, older: &[(&str, String)]) -> String {
    let (rec, cp) = (n.file("records.log"), n.file("checkpoints.log"));
    std::fs::write(&rec, there).unwrap();
    std::fs::write(&cp, lines(&cp)[..counted].concat()).unwrap();
    for (f, text) in older {
        std::fs::write(n.dir.join(f), text).unwrap();
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            a_little_later();
            for (f, _) in older {
                std::fs::rename(n.dir.join(f), n.file(f)).unwrap();
            }
        });
        match approvals_state(&n.dir, NOW + 5) {
            Ok(_) => format!("an answer: {:?}", n.gate(1, NOW + 5)),
            Err(e) => e.to_string(),
        }
    })
}

/// What a read had before it once is still there at every later look, also when no checkpoint counted it yet.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ar34_what_a_read_saw_without_a_checkpoint_is_still_there_or_it_does_not_answer() {
    for kind in ["consume", "deny"] {
        for case in ["whole", "half", "one more", "both files", "a shorter half"] {
            let (n, _, _) = with_last(kind);
            n.send(&n.event("request", &n.ask(2, NOW + 3), NOW + 3), NOW + 3)
                .unwrap();
            let r = lines(&n.file("records.log"));
            let c = lines(&n.file("checkpoints.log"));
            let last = r.len() - 2;
            let before = r[..last].concat();
            let half = &r[last][..r[last].len() / 2];
            let there = match case {
                "half" | "a shorter half" => format!("{before}{half}"),
                "one more" => r.concat(),
                _ => r[..=last].concat(),
            };
            let mut older = vec![("records.log", before.clone())];
            if case == "a shorter half" {
                older[0].1 += &half[..half.len() / 2];
            }
            if case == "both files" {
                older.push(("checkpoints.log", c[..last].concat()));
            }
            let said = exchanged(&n, &there, last, &older);
            assert!(said.contains("no longer there"), "{kind}, {case}: {said}");
            assert!(said.contains("sk again"), "{kind}, {case}: {said}");
        }
    }
}

/// The same for the checkpoints: one that was read stands there at every later look, whatever the records do.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ar35_a_checkpoint_that_was_read_is_still_there_or_the_read_does_not_answer() {
    let (n, _, _) = with_last("consume");
    let (r, c) = (
        lines(&n.file("records.log")),
        lines(&n.file("checkpoints.log")),
    );
    // the same records under other checkpoints: the one over the third record is not in it
    let other = [&c[0][..], &c[1], &c[3]].concat();
    let said = exchanged(&n, &r.concat(), 3, &[("checkpoints.log", other)]);
    assert!(said.contains("no longer there"), "{said}");
}

/// A line that was half written at a look, gets its end and then its checkpoint: what was read is still there, and it is an answer.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ar36_a_line_that_is_finished_during_the_looks_is_an_answer() {
    for kind in ["consume", "deny"] {
        let (n, _, _) = with_last(kind);
        let whole = n.files();
        let (rec, cp) = (n.file("records.log"), n.file("checkpoints.log"));
        let (r, c) = (lines(&rec).pop().unwrap(), lines(&cp).pop().unwrap());
        cut_last_line(&rec, r.len() / 2);
        cut_last_line(&cp, 0);
        std::thread::scope(|s| {
            s.spawn(|| {
                a_little_later();
                add(&rec, &r[r.len() / 2..]);
                a_little_later();
                add(&cp, &c);
            });
            assert_eq!(n.gate(1, NOW + 4), in_force(kind));
        });
        assert!(n.files() == whole, "{kind}: a read changed the ledger");
    }
}
