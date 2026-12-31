//! `work request` shows what the ledger holds for one request, before anybody signs an answer: every term, in full, and where the request
//! stands. It writes nothing, takes the whole id only, and shows nothing of a ledger that does not verify. Fixed keys and synthetic data.
#![cfg(unix)] // Unix only: makes node keys, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod utc;
use entropa_approvals::{
    encode, key_id, node_id, sign, ActionClass, Actor, Directory, Event, ReasonCode, Role,
};
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_gate::work::{approval_terms, configure, record_approval, set_directory};
use std::path::PathBuf;

fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}
fn now() -> u64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    d.unwrap().as_secs()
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
        let public = std::fs::read_to_string(dir.join("node.pub")).unwrap();
        let key = |n| Probe::from_signing_key_hex(&hash(n)).unwrap();
        let n = Node {
            id: node_id(public.trim()),
            _t: t,
            dir,
            bob: key(0xb1),
            human: key(0xc1),
        };
        set_directory(&n.dir, &n.people()).unwrap();
        n
    }
    fn people(&self) -> Directory {
        let mut d = Directory::new();
        for (k, role, may_approve) in [
            (&self.bob, Role::Ai, vec![]),
            (&self.human, Role::Human, vec![ActionClass::Merge]),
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
    fn bob_id(&self) -> String {
        key_id(&self.bob.pubkey_hex())
    }
    fn human_id(&self) -> String {
        key_id(&self.human.pubkey_hex())
    }
    fn ask(&self, version: u8, subject: u8, at: u64, secs: u64) -> Event {
        let make = if version == 3 {
            Event::request_v3
        } else {
            Event::request_for_node
        };
        let class = ActionClass::Merge;
        make(
            &self.id,
            &self.bob_id(),
            at,
            class,
            &hash(subject),
            "release-2",
            secs,
        )
    }
    fn send(&self, k: &Probe, e: &Event, at: u64) {
        record_approval(&self.dir, &encode(&sign(k, e).unwrap()).unwrap(), at).unwrap();
    }
    /// Puts an event into the ledger under a right checkpoint, as a program of another version did.
    fn put(&self, k: &Probe, e: &Event, label: &str, at: u64) {
        let payload = encode(&sign(k, e).unwrap()).unwrap();
        let record = encode_record(&payload, Some(label)).unwrap();
        let seed = std::fs::read_to_string(self.dir.join("platinum.key")).unwrap();
        let key = Probe::from_signing_key_hex(seed.trim()).unwrap();
        entropa_nodecore::append_record_v2(&self.dir, "approvals", &key, &record, at).unwrap();
    }
    fn yes(&self, ask: &Event, at: u64) {
        let e = Event::approve_request(ask, &self.human_id(), at, None, None).unwrap();
        self.send(&self.human, &e, at);
    }
    /// Exit code, standard output and standard error of the program.
    fn show(&self, more: &[&str]) -> (i32, String, String) {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
            .args(["work", "request", "--dir", self.dir.to_str().unwrap()])
            .args(more)
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).to_string();
        (o.status.code().unwrap(), text(&o.stdout), text(&o.stderr))
    }
    fn state(&self, ask: &Event) -> String {
        let (code, out, err) = self.show(&["--id", &ask.request_id]);
        assert_eq!(code, 0, "{err}");
        let line = out.lines().find_map(|l| l.strip_prefix("state: "));
        line.unwrap().to_string()
    }
    /// Every file under the node's directory, with its bytes.
    fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let (mut dirs, mut v) = (vec![self.dir.clone()], Vec::new());
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else {
                    let b = std::fs::read(&p).unwrap();
                    v.push((p, b));
                }
            }
        }
        v.sort();
        v
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr1_every_term_of_the_request_stands_on_a_line_and_nothing_is_written() {
    let n = Node::new();
    let t = now() - 100;
    let ask = n.ask(3, 1, t, 5_400);
    n.send(&n.bob, &ask, t);
    let before = n.files();
    let (code, out, err) = n.show(&["--id", &ask.request_id]);
    assert_eq!((code, err.as_str()), (0, ""));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 11, "{out}");
    for want in [
        format!("request: {}", ask.request_id),
        "version: 3".into(),
        format!("asked by: {} (ai)", n.bob_id()),
        format!("node: {}", n.id),
        "class: merge".into(),
        format!("subject: {}", hash(1)),
        "label (the requester's own word): release-2".into(),
        "usable for: 1 hour 30 minutes (5400 seconds)".into(),
        "state: waits for an answer".into(),
    ] {
        assert!(lines.contains(&want.as_str()), "{want}\n{out}");
    }
    for (name, at) in [("asked at", t), ("usable until", t + 5_400)] {
        let line = lines.iter().find(|l| l.starts_with(name)).unwrap();
        assert_eq!(**line, format!("{name}: {} ({at})", utc::utc(at)));
    }
    assert_eq!(n.files(), before, "something was written");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr2_the_state_is_the_one_the_gate_goes_by() {
    let n = Node::new();
    let t = now() - 200;
    let ask = n.ask(3, 1, t, 3_600);
    n.send(&n.bob, &ask, t);
    n.yes(&ask, t + 1);
    let approved = format!("approved by {}, not used yet", n.human_id());
    assert_eq!(n.state(&ask), approved);
    let used = Event::consume_request(&ask, &n.bob_id(), t + 2).unwrap();
    n.send(&n.bob, &used, t + 2);
    assert_eq!(n.state(&ask), "used");
    let no = n.ask(3, 2, t + 3, 3_600);
    n.send(&n.bob, &no, t + 3);
    let e = Event::deny_request(&no, &n.human_id(), t + 4, ReasonCode::TooRisky, None, None);
    n.send(&n.human, &e.unwrap(), t + 4);
    assert_eq!(n.state(&no), "denied");
    let (late, slow) = (n.ask(3, 3, t + 5, 60), n.ask(3, 4, t + 5, 60));
    n.send(&n.bob, &late, t + 5);
    n.send(&n.bob, &slow, t + 5);
    n.yes(&slow, t + 6);
    assert_eq!(n.state(&late), "over: nobody answered in time");
    assert_eq!(n.state(&slow), "over: approved, and not used in time");
    // the approver taken out after the use: the record that does not count any more is named
    let mut d = n.people();
    d.actors.get_mut(&n.bob_id()).unwrap().revoked_at = Some(2);
    set_directory(&n.dir, &d).unwrap();
    assert_eq!(
        n.state(&ask),
        "unsettled: record 2 does not count (revoked)"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr3_a_request_of_an_older_version_says_what_its_approval_does_not_cover() {
    let n = Node::new();
    let t = now() - 100;
    let old = n.ask(2, 1, t, 3_600);
    n.put(&n.bob, &old, "approval.request", t);
    let (code, out, _) = n.show(&["--id", &old.request_id]);
    assert_eq!(code, 0);
    let note = "note: label and lifetime are not covered by the approver's signature";
    assert!(out.contains("version: 2") && out.contains(note), "{out}");
    n.send(&n.bob, &n.ask(3, 2, t + 1, 3_600), t + 1);
    assert!(n.state(&old).starts_with("shut: "), "{}", n.state(&old));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr4_only_a_whole_id_is_taken_and_one_that_is_not_there_is_an_error() {
    let n = Node::new();
    let t = now() - 100;
    let ask = n.ask(3, 1, t, 3_600);
    n.send(&n.bob, &ask, t);
    let id = &ask.request_id;
    for bad in [
        &id[..8],
        &id[..63],
        &format!("{id}0"),
        &id.to_uppercase(),
        "",
    ] {
        let (code, out, _) = n.show(&["--id", bad]);
        assert_eq!((code, out.as_str()), (2, ""), "{bad:?}");
    }
    let (code, out, err) = n.show(&["--id", &hash(9)]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("no such request"), "{err}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr5_nothing_is_shown_of_a_ledger_that_does_not_verify() {
    for what in [
        "a record without its checkpoint",
        "a changed record",
        "no directory",
    ] {
        let n = Node::new();
        let t = now() - 100;
        let ask = n.ask(3, 1, t, 3_600);
        n.send(&n.bob, &ask, t);
        n.yes(&ask, t + 1);
        let at = |f: &str| n.dir.join("approvals").join(f);
        match what {
            "a record without its checkpoint" => {
                let text = std::fs::read_to_string(at("checkpoints.log")).unwrap();
                let first = text.split_inclusive('\n').next().unwrap();
                std::fs::write(at("checkpoints.log"), first).unwrap();
            }
            "a changed record" => {
                let text = std::fs::read_to_string(at("records.log")).unwrap();
                let end = text.len() - 1;
                let last = if text[..end].ends_with('0') { "1" } else { "0" };
                std::fs::write(at("records.log"), format!("{}{last}\n", &text[..end - 1])).unwrap();
            }
            _ => std::fs::write(n.dir.join("approvals-directory.json"), "{").unwrap(),
        }
        let before = n.files();
        for more in [vec!["--id", ask.request_id.as_str()], vec![]] {
            let (code, out, err) = n.show(&more);
            assert_eq!((code, out.as_str()), (1, ""), "{what}: {err}");
            assert!(!err.contains("release-2"), "{what}: {err}");
        }
        assert_eq!(n.files(), before, "{what}: something was written");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr6_without_an_id_the_requests_that_are_still_open_are_listed() {
    let n = Node::new();
    let t = now() - 200;
    assert_eq!(n.show(&[]), (0, "no open request\n".into(), String::new()));
    let (a, b, over) = (
        n.ask(3, 1, t, 3_600),
        n.ask(3, 2, t, 3_600),
        n.ask(3, 3, t, 60),
    );
    for ask in [&a, &b, &over] {
        n.send(&n.bob, ask, t);
    }
    n.yes(&b, t + 1);
    let end = t + 3_600;
    let want = format!(
        "{} class=merge until={end} waits for an answer\n{} class=merge until={end} approved by {}, not used yet\n",
        a.request_id,
        b.request_id,
        n.human_id()
    );
    assert_eq!(n.show(&[]), (0, want, String::new()));
}

/// A request that the replay does not take has no terms to show: its signer is revoked from before it, or its id is not that of its fields.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr7_a_request_that_does_not_count_is_not_shown() {
    let n = Node::new();
    let t = now() - 100;
    let ask = n.ask(3, 1, t, 3_600);
    n.send(&n.bob, &ask, t);
    let mut wrong = Event::request(&n.bob_id(), t, ActionClass::Merge, &hash(2), "work", 3_600);
    wrong.request_id = hash(7);
    n.put(&n.bob, &wrong, "approval.request", t);
    let (code, out, err) = n.show(&["--id", &hash(7)]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("record 1 does not count"), "{err}");
    let mut d = n.people();
    d.actors.get_mut(&n.bob_id()).unwrap().revoked_at = Some(0);
    set_directory(&n.dir, &d).unwrap();
    let (code, out, err) = n.show(&["--id", &ask.request_id]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("record 0 does not count (revoked)"), "{err}");
    assert_eq!(n.show(&[]), (0, "no open request\n".into(), String::new()));
}

/// The second line that `work approve` prints is said to the second, for any lifetime, and the label is not in it.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr8_a_lifetime_is_never_rounded_and_the_words_do_not_repeat_the_label() {
    let n = Node::new();
    let t = now() - 100;
    for (i, (secs, words)) in [
        (60, "1 minute"),
        (3_661, "1 hour 1 minute 1 second"),
        (86_401, "1 day 1 second"),
        (604_799, "6 days 23 hours 59 minutes 59 seconds"),
    ]
    .into_iter()
    .enumerate()
    {
        let ask = n.ask(3, i as u8, t, secs);
        n.send(&n.bob, &ask, t);
        let terms = approval_terms(&n.dir, i as u64).unwrap();
        let (first, second) = terms.split_once('\n').unwrap();
        assert!(first.contains(" ref=release-2 "), "{first}");
        let (who, node, end) = (n.bob_id(), &n.id, utc::utc(t + secs));
        assert_eq!(
            second,
            format!("asked by {who} (ai) for node {node}, usable for {words}, until {end}")
        );
    }
}

/// A time that is no date, an asker who has gone from the directory, a request that names no node: said so, without an error.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr9_what_cannot_be_said_in_words_is_said_to_be_missing() {
    let n = Node::new();
    let far = (1 << 53) - 1;
    let ask = n.ask(3, 1, far, 3_600);
    n.put(&n.bob, &ask, "approval.request", now());
    let terms = approval_terms(&n.dir, 0).unwrap();
    let end = far + 3_600;
    assert!(terms.contains(&format!(" expires={end}\n")), "{terms}");
    assert!(
        terms.ends_with(", until no date, the number is too large"),
        "{terms}"
    );
    let mut d = n.people();
    d.actors.remove(&n.bob_id()).unwrap();
    set_directory(&n.dir, &d).unwrap();
    let terms = approval_terms(&n.dir, 0).unwrap();
    let who = format!("\nasked by {} (role unknown) for node ", n.bob_id());
    assert!(terms.contains(&who), "{terms}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr10_the_terms_of_an_older_version_say_what_the_signature_does_not_cover() {
    let n = Node::new();
    let t = now() - 100;
    let first = Event::request(&n.bob_id(), t, ActionClass::Merge, &hash(1), "work", 3_600);
    n.put(&n.bob, &first, "approval.request", t);
    n.put(&n.bob, &n.ask(2, 2, t, 3_600), "approval.request", t);
    n.put(&n.bob, &n.ask(3, 3, t, 3_600), "approval.request", t);
    let note = "\nnote: label and lifetime are not covered by the approver's signature";
    let node = format!(" for node {}, ", n.id);
    for (i, node, noted) in [
        (0, " for node none named, ", true),
        (1, node.as_str(), true),
        (2, node.as_str(), false),
    ] {
        let terms = approval_terms(&n.dir, i).unwrap();
        assert!(terms.contains(node), "{i}: {terms}");
        assert_eq!(terms.ends_with(note), noted, "{i}: {terms}");
    }
}

/// Older programs took an answer that came before its request. The terms shown are those of the request, and the state is the gate's.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr11_a_request_whose_id_was_named_by_an_answer_before_it_is_shown() {
    let n = Node::new();
    let t = now() - 100;
    let ask = n.ask(2, 1, t, 3_600);
    let yes = Event::approve_request(&ask, &n.human_id(), t, None, None).unwrap();
    n.put(&n.human, &yes, "approval.approve", t);
    let (code, out, err) = n.show(&["--id", &ask.request_id]);
    assert_eq!((code, out.as_str()), (1, ""), "an answer alone: {err}");
    assert!(err.contains("no such request"), "{err}");
    n.put(&n.bob, &ask, "approval.request", t);
    let (code, out, err) = n.show(&["--id", &ask.request_id]);
    assert_eq!(code, 0, "{err}");
    let end = format!("({})", t + 3_600);
    assert!(out.contains("version: 2") && out.contains(&end), "{out}");
    // the early answer counts for nothing
    assert_eq!(n.state(&ask), "waits for an answer");
    // the terms printed for either record are of the same request
    let of = |i| entropa_gate::work::approval_terms(&n.dir, i).unwrap();
    assert_eq!(of(0), of(1));
    assert!(of(1).contains(&format!("expires={}", t + 3_600)));
    // a request that does not count is named by its own record, not by the first one with its id
    let mut d = n.people();
    d.actors.get_mut(&n.bob_id()).unwrap().revoked_at = Some(0);
    set_directory(&n.dir, &d).unwrap();
    let (code, out, err) = n.show(&["--id", &ask.request_id]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("record 1 does not count (revoked)"), "{err}");
}
