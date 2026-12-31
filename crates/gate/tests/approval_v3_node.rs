//! A node and the approval events of version 3. It takes requests and approvals of version 3 only. Of version 2 it still takes a denial and a
//! use, which only take permission away, until the first event of version 3 is in its ledger. It records neither an approval nor a use of a
//! request that is unsettled. Fixed keys and synthetic data.
#![cfg(unix)] // Unix only: makes node keys, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_approvals::{
    check, encode, key_id, node_id, sign, ActionClass, Actor, AttestationPolicy, BlockReason,
    Directory, Event, GateDecision, ReasonCode, Role,
};
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_gate::work::{
    approval_terms, approvals_state, configure, read_approvals, record_approval, set_directory,
    WorkError,
};
use std::path::PathBuf;

const NOW: u64 = 1_800_000_000;

fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}
fn probe(n: u8) -> Probe {
    Probe::from_signing_key_hex(&hash(n)).unwrap()
}
fn id(k: &Probe) -> String {
    key_id(&k.pubkey_hex())
}

struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    id: String,
    bob: Probe,
    human: Probe,
    second: Probe,
}
impl Node {
    fn new() -> Node {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("node");
        entropa_gate::keys::init(&dir).unwrap();
        configure(&dir, &Probe::spawn().pubkey_hex(), "work-node", &[]).unwrap();
        let public = std::fs::read_to_string(dir.join("node.pub")).unwrap();
        let n = Node {
            id: node_id(public.trim()),
            _t: t,
            dir,
            bob: probe(0xb1),
            human: probe(0xc1),
            second: probe(0xc2),
        };
        set_directory(&n.dir, &n.people()).unwrap();
        n
    }
    /// bob asks, and either human decides.
    fn people(&self) -> Directory {
        let mut d = Directory::new();
        for (k, role, may_approve) in [
            (&self.bob, Role::Ai, vec![]),
            (&self.human, Role::Human, vec![ActionClass::Merge]),
            (&self.second, Role::Human, vec![ActionClass::Merge]),
        ] {
            d.add(Actor {
                pubkey_hex: k.pubkey_hex(),
                role,
                may_approve,
                may_attest_for: vec![],
                revoked_at: None,
            });
        }
        d
    }
    fn ask(&self, version: u8, subject: u8, at: u64) -> Event {
        self.ask_for(&self.id, version, subject, at)
    }
    fn ask_for(&self, node: &str, version: u8, subject: u8, at: u64) -> Event {
        let make = if version == 3 {
            Event::request_v3
        } else {
            Event::request_for_node
        };
        let (class, bob) = (ActionClass::Merge, id(&self.bob));
        make(node, &bob, at, class, &hash(subject), "work", 3600)
    }
    /// The signed event of `kind` on the request `ask`, in the version of the request, decided by `who`.
    fn event(&self, kind: &str, who: &Probe, ask: &Event, at: u64) -> String {
        let (k, e) = match kind {
            "request" => (&self.bob, Ok(ask.clone())),
            "approve" => (who, Event::approve_request(ask, &id(who), at, None, None)),
            "deny" => (
                who,
                Event::deny_request(ask, &id(who), at, ReasonCode::NotAuthorised, None, None),
            ),
            _ => (&self.bob, Event::consume_request(ask, &id(&self.bob), at)),
        };
        encode(&sign(k, &e.unwrap()).unwrap()).unwrap()
    }
    fn send(&self, kind: &str, ask: &Event, at: u64) -> Result<u64, WorkError> {
        record_approval(&self.dir, &self.event(kind, &self.human, ask, at), at)
    }
    /// Puts an event into the ledger under a right checkpoint, as the program before this version did.
    fn put(&self, kind: &str, ask: &Event, at: u64) {
        let payload = self.event(kind, &self.human, ask, at);
        let record = encode_record(&payload, Some(&format!("approval.{kind}"))).unwrap();
        let seed = std::fs::read_to_string(self.dir.join("platinum.key")).unwrap();
        let key = Probe::from_signing_key_hex(seed.trim()).unwrap();
        entropa_nodecore::append_record_v2(&self.dir, "approvals", &key, &record, at).unwrap();
    }
    fn gate(&self, subject: u8, now: u64) -> GateDecision {
        let none = AttestationPolicy {
            accepted_for: vec![],
        };
        let state = approvals_state(&self.dir, now).unwrap();
        check(&state, ActionClass::Merge, &hash(subject), now, &none)
    }
    fn shut(&self, subject: u8, now: u64, why: BlockReason, what: &str) {
        assert_eq!(
            self.gate(subject, now),
            GateDecision::Blocked(why),
            "{what}"
        );
    }
    fn open(&self, subject: u8, now: u64) -> bool {
        matches!(self.gate(subject, now), GateDecision::Allowed { .. })
    }
    fn events(&self) -> usize {
        read_approvals(&self.dir).unwrap().len()
    }
    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("approvals").join(name)
    }
}
fn refused(r: Result<u64, WorkError>) -> String {
    match r {
        Err(WorkError::Refused(c)) => c.into(),
        other => format!("not a refusal: {other:?}"),
    }
}

#[test]
fn nv1_a_question_of_version_3_goes_its_whole_way_at_a_node() {
    let n = Node::new();
    let ask = n.ask(3, 1, NOW);
    assert_eq!(n.send("request", &ask, NOW).ok(), Some(0));
    assert_eq!(n.send("approve", &ask, NOW + 1).ok(), Some(1));
    assert!(n.open(1, NOW + 2));
    let terms = approval_terms(&n.dir, 1).unwrap();
    assert!(terms.contains(" ref=work valid_for_secs=3600 "), "{terms}");
    assert_eq!(n.send("consume", &ask, NOW + 2).ok(), Some(2));
    n.shut(1, NOW + 3, BlockReason::AlreadyUsed, "used");
    let ask = n.ask(3, 2, NOW + 3);
    assert_eq!(n.send("request", &ask, NOW + 3).ok(), Some(3));
    assert_eq!(n.send("deny", &ask, NOW + 4).ok(), Some(4));
    n.shut(2, NOW + 5, BlockReason::Denied, "denied");
    // for another node
    let other = n.ask_for(&hash(0xee), 3, 3, NOW + 5);
    assert_eq!(refused(n.send("request", &other, NOW + 5)), "wrong_node");
    assert_eq!(n.events(), 5);
}

#[test]
fn nv2_before_version_3_begins_a_node_takes_of_version_2_only_what_takes_away() {
    let n = Node::new();
    let (a, b, c) = (n.ask(2, 1, NOW), n.ask(2, 2, NOW), n.ask(2, 3, NOW));
    for ask in [&a, &b, &c] {
        n.put("request", ask, NOW);
    }
    n.put("approve", &a, NOW + 1);
    assert!(n.open(1, NOW + 2), "the setup: approved before the change");
    let new = n.ask(2, 4, NOW + 2);
    for (what, r) in [
        ("a request", n.send("request", &new, NOW + 2)),
        ("an approval", n.send("approve", &b, NOW + 2)),
    ] {
        assert_eq!(refused(r), "unsupported_version", "{what}");
    }
    assert_eq!(n.events(), 4);
    n.shut(2, NOW + 2, BlockReason::Pending, "no approval came in");
    assert_eq!(n.send("consume", &a, NOW + 2).ok(), Some(4), "a use");
    n.shut(1, NOW + 3, BlockReason::AlreadyUsed, "used");
    assert_eq!(n.send("deny", &c, NOW + 3).ok(), Some(5), "a denial");
    n.shut(3, NOW + 4, BlockReason::Denied, "denied");
}

#[test]
fn nv3_the_first_event_of_version_3_ends_what_was_open_in_version_2() {
    let n = Node::new();
    let (a, b) = (n.ask(2, 1, NOW), n.ask(2, 2, NOW));
    n.put("request", &a, NOW);
    n.put("request", &b, NOW);
    n.put("approve", &a, NOW + 1);
    assert_eq!(
        n.send("request", &n.ask(3, 9, NOW + 2), NOW + 2).ok(),
        Some(3)
    );
    n.shut(
        1,
        NOW + 3,
        BlockReason::OlderVersion,
        "approved in version 2",
    );
    for (kind, ask) in [("consume", &a), ("deny", &b)] {
        assert_eq!(
            refused(n.send(kind, ask, NOW + 3)),
            "older_version",
            "{kind}"
        );
    }
    // and a request or an approval of version 2 is refused as before
    let new = n.ask(2, 5, NOW + 3);
    for (kind, ask) in [("request", &new), ("approve", &b)] {
        assert_eq!(
            refused(n.send(kind, ask, NOW + 3)),
            "unsupported_version",
            "{kind}"
        );
    }
    assert_eq!(n.events(), 4);
    // asked again, it opens
    let again = n.ask(3, 1, NOW + 4);
    n.send("request", &again, NOW + 4).unwrap();
    n.send("approve", &again, NOW + 5).unwrap();
    assert!(n.open(1, NOW + 6));
}

#[test]
fn nv4_a_record_of_version_2_that_a_stop_left_is_finished_or_set_aside_by_its_kind() {
    // the program judges by the clock of this computer
    let t = now();
    let t0 = t - 10;
    for kind in ["request", "approve", "deny", "consume"] {
        let n = Node::new();
        let ask = n.ask(2, 1, t0);
        n.put("request", &n.ask(2, 9, t0), t0);
        let before: &[&str] = match kind {
            "request" => &[],
            "approve" | "deny" => &["request"],
            _ => &["request", "approve"],
        };
        for k in before {
            n.put(k, &ask, t0 + 1);
        }
        n.put(kind, &ask, t0 + 2);
        // the stop: its checkpoint was never written
        let lines = std::fs::read_to_string(n.file("checkpoints.log")).unwrap();
        let keep: Vec<_> = lines.split_inclusive('\n').collect();
        std::fs::write(n.file("checkpoints.log"), keep[..keep.len() - 1].concat()).unwrap();
        // the program itself, so that what it says is seen
        let next = n.event("request", &n.human, &n.ask(3, 2, t), t);
        let o = program(&n, &next);
        let said = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(o.status.success(), "{kind}: {said}");
        let aside = n.file("records.log.uncovered-1").exists();
        if matches!(kind, "deny" | "consume") {
            assert!(
                !aside && said.contains("finished: it counts"),
                "{kind}: {said}"
            );
            let why = if kind == "deny" {
                BlockReason::Denied
            } else {
                BlockReason::AlreadyUsed
            };
            n.shut(1, t0 + 3, why, kind);
            assert_eq!(n.events(), before.len() + 3, "{kind}");
        } else {
            assert!(
                aside && said.contains("ask again as version 3"),
                "{kind}: {said}"
            );
            assert!(!n.open(1, t0 + 3), "{kind}");
            assert_eq!(n.events(), before.len() + 2, "{kind}");
        }
    }
}
fn now() -> u64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    d.unwrap().as_secs()
}
fn program(n: &Node, event: &str) -> std::process::Output {
    use std::io::Write;
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(["work", "approve", "--dir", n.dir.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(event.as_bytes());
    c.wait_with_output().unwrap()
}

/// Whether version 3 has begun is judged under the hold of the lock the event is written under.
#[test]
fn nv5_the_first_event_of_version_3_and_a_use_of_version_2_at_once_are_taken_one_after_the_other() {
    let (mut first, mut second) = (0, 0);
    for round in 0..40 {
        let n = Node::new();
        let ask = n.ask(2, 1, NOW);
        n.put("request", &ask, NOW);
        n.put("approve", &ask, NOW + 1);
        let new = n.event("request", &n.human, &n.ask(3, 2, NOW + 2), NOW + 2);
        let used = n.event("consume", &n.human, &ask, NOW + 2);
        let gate = std::sync::Barrier::new(2);
        let go = |e: &str| {
            gate.wait();
            loop {
                match record_approval(&n.dir, e, NOW + 2) {
                    Err(WorkError::Io(_)) => std::thread::yield_now(),
                    r => return r,
                }
            }
        };
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| go(&new));
            let b = s.spawn(|| go(&used));
            (a.join().unwrap(), b.join().unwrap())
        });
        let state = approvals_state(&n.dir, NOW + 3).unwrap();
        assert_eq!(state.rejected, [], "round {round}");
        assert!(a.is_ok(), "round {round}: {a:?}");
        match b {
            Ok(at) => {
                assert_eq!(at, 2, "round {round}: a use after version 3 began");
                n.shut(1, NOW + 3, BlockReason::AlreadyUsed, "used first");
                first += 1;
            }
            r => {
                assert_eq!(refused(r), "older_version", "round {round}");
                n.shut(1, NOW + 3, BlockReason::OlderVersion, "asked first");
                second += 1;
            }
        }
    }
    println!("the use came first {first} times and second {second} times");
}

/// The directory changes after an event counted. Whatever the change was, the door takes no approval and no use of that request.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn nv6_the_door_takes_no_approval_and_no_use_of_an_unsettled_request() {
    for before in ["deny", "consume", "approve"] {
        let n = Node::new();
        let ask = n.ask(3, 1, NOW);
        n.send("request", &ask, NOW).unwrap();
        if before == "consume" {
            n.send("approve", &ask, NOW + 1).unwrap();
        }
        n.send(before, &ask, NOW + 2).unwrap();
        let was = n.gate(1, NOW + 3);
        let mut d = n.people();
        d.actors.remove(&id(&n.human)).unwrap();
        set_directory(&n.dir, &d).unwrap();
        let count = n.events();
        for kind in ["approve", "consume"] {
            let e = n.event(kind, &n.second, &ask, NOW + 4);
            assert_eq!(
                refused(record_approval(&n.dir, &e, NOW + 4)),
                "unsettled",
                "{before}, then {kind}"
            );
            assert!(!n.open(1, NOW + 5), "{before}, then {kind}");
        }
        assert_eq!(n.events(), count, "{before}: nothing recorded");
        // the change undone, everything is as it was
        set_directory(&n.dir, &n.people()).unwrap();
        assert_eq!(n.gate(1, NOW + 3), was, "{before}");
        // a denial only takes away, so it is taken there
        set_directory(&n.dir, &d).unwrap();
        let no = n.event("deny", &n.second, &ask, NOW + 5);
        assert!(record_approval(&n.dir, &no, NOW + 5).is_ok(), "{before}");
        n.shut(1, NOW + 6, BlockReason::Denied, before);
        // and the question asked anew is another one
        let again = n.ask(3, 1, NOW + 7);
        n.send("request", &again, NOW + 7).unwrap();
        let yes = n.event("approve", &n.second, &again, NOW + 8);
        record_approval(&n.dir, &yes, NOW + 8).unwrap();
        assert!(n.open(1, NOW + 9), "{before}: asked again");
    }
}

/// An event of a version this program does not know may be a good one: the program is too old, and no other ledger's files were put here.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn nv7_an_event_of_a_newer_version_in_the_ledger_says_that_the_program_is_too_old() {
    let n = Node::new();
    let ask = n.ask(3, 1, NOW);
    n.send("request", &ask, NOW).unwrap();
    let newer = n
        .event("approve", &n.human, &ask, NOW + 1)
        .replace("\"v\":3", "\"v\":4");
    let record = encode_record(&newer, Some("approval.approve")).unwrap();
    let seed = std::fs::read_to_string(n.dir.join("platinum.key")).unwrap();
    let key = Probe::from_signing_key_hex(seed.trim()).unwrap();
    entropa_nodecore::append_record_v2(&n.dir, "approvals", &key, &record, NOW + 1).unwrap();
    let read = read_approvals(&n.dir).unwrap_err().to_string();
    let door = format!("{:?}", n.send("deny", &ask, NOW + 2).unwrap_err());
    for e in [read, door] {
        assert!(
            e.contains("record 1") && e.contains("newer version than this program knows"),
            "{e}"
        );
        assert!(e.contains("update the program"), "{e}");
    }
}

/// A node that was in use before has questions of version 2 in its ledger. A directory without their approver shuts the used one and the
/// unused one alike, and no use is taken; one in which only the use stopped counting does not open the used one again. With the directory put
/// back, the use of the unused one is recorded and counts.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn nv8_a_change_of_the_directory_shuts_the_questions_of_version_2_from_before() {
    let n = Node::new();
    let (used, unused) = (n.ask(2, 1, NOW), n.ask(2, 2, NOW));
    for ask in [&used, &unused] {
        n.put("request", ask, NOW);
        n.put("approve", ask, NOW + 1);
    }
    n.put("consume", &used, NOW + 2);
    n.shut(1, NOW + 3, BlockReason::AlreadyUsed, "the setup: used");
    assert!(n.open(2, NOW + 3), "the setup: not used yet");

    let mut d = n.people();
    d.actors.remove(&id(&n.human)).unwrap();
    set_directory(&n.dir, &d).unwrap();
    // no approval counts any more
    for (subject, what) in [(1, "used"), (2, "not used yet")] {
        n.shut(subject, NOW + 3, BlockReason::Pending, what);
    }
    for ask in [&used, &unused] {
        assert_eq!(refused(n.send("consume", ask, NOW + 3)), "unsettled");
    }
    assert_eq!(n.events(), 5, "nothing recorded");

    // the approval counts, its use does not
    let mut d = n.people();
    d.actors.get_mut(&id(&n.bob)).unwrap().revoked_at = Some(4);
    set_directory(&n.dir, &d).unwrap();
    n.shut(1, NOW + 3, BlockReason::Unsettled, "the use taken away");

    set_directory(&n.dir, &n.people()).unwrap();
    n.shut(1, NOW + 4, BlockReason::AlreadyUsed, "put back: used");
    assert!(n.open(2, NOW + 4), "put back: not used yet");
    assert_eq!(n.send("consume", &unused, NOW + 4).ok(), Some(5));
    n.shut(2, NOW + 5, BlockReason::AlreadyUsed, "its use counts");
}

/// An approver whose key is revoked from now on: what they approved and nobody used opens nothing, and its use is not taken. What was used
/// before stays used, somebody else's approval stands, and the question asked again is open.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn nv9_an_unused_approval_ends_with_the_key_of_its_approver() {
    let n = Node::new();
    let (used, unused, other) = (n.ask(3, 1, NOW), n.ask(3, 2, NOW), n.ask(3, 3, NOW));
    for (ask, who) in [(&used, &n.human), (&unused, &n.human), (&other, &n.second)] {
        n.send("request", ask, NOW).unwrap();
        record_approval(&n.dir, &n.event("approve", who, ask, NOW + 1), NOW + 1).unwrap();
    }
    n.send("consume", &used, NOW + 2).unwrap();
    let count = n.events();
    let mut d = n.people();
    d.actors.get_mut(&id(&n.human)).unwrap().revoked_at = Some(count);
    set_directory(&n.dir, &d).unwrap();
    n.shut(1, NOW + 3, BlockReason::AlreadyUsed, "used before");
    n.shut(2, NOW + 3, BlockReason::ApproverRevoked, "not used");
    assert!(n.open(3, NOW + 3), "somebody else's approval");
    let use_it = n.send("consume", &unused, NOW + 3);
    assert_eq!(refused(use_it), "approver_revoked");
    assert_eq!(refused(n.send("consume", &used, NOW + 3)), "bad_consume");
    assert_eq!(n.events(), count, "nothing recorded");
    assert!(n.send("consume", &other, NOW + 3).is_ok());
    let again = n.ask(3, 2, NOW + 4);
    n.send("request", &again, NOW + 4).unwrap();
    let yes = n.event("approve", &n.second, &again, NOW + 5);
    record_approval(&n.dir, &yes, NOW + 5).unwrap();
    assert!(n.open(2, NOW + 6), "asked again");
}

/// A use may be dated in time and come to the node a little after the end. The end does not hide that the approver was revoked.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn nv10_the_use_of_a_revoked_approval_is_refused_just_after_its_end_too() {
    for revoked in [false, true] {
        let n = Node::new();
        let ask = n.ask(3, 1, NOW);
        n.send("request", &ask, NOW).unwrap();
        n.send("approve", &ask, NOW + 1).unwrap();
        let mut d = n.people();
        d.actors.get_mut(&id(&n.human)).unwrap().revoked_at = revoked.then_some(2);
        set_directory(&n.dir, &d).unwrap();
        let end = NOW + 3600;
        let r = record_approval(&n.dir, &n.event("consume", &n.human, &ask, end), end + 60);
        if revoked {
            assert_eq!(refused(r), "approver_revoked");
        } else {
            assert_eq!(r.ok(), Some(2));
        }
    }
}
