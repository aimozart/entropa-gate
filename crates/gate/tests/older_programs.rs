//! What programs of an earlier build do with a ledger that holds approval events of a version they do not know, and what this program makes of
//! the ledger afterwards. Not part of the ordinary run, as it needs those builds. To repeat it with the next version:
//!
//! `OLDER_PROGRAMS='name=/path/to/entropa-gate;other name=/path' cargo test -p entropa-gate --test older_programs -- --ignored --nocapture`
//!
//! The run of 30 December 2026 is in docs/evidence/approval-v3-older-programs.txt. Fixed keys and synthetic data.
#![cfg(unix)] // Unix only: makes node keys, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_approvals::{
    check, encode, key_id, node_id, sign, ActionClass, Actor, AttestationPolicy, BlockReason,
    Directory, Event, GateDecision, ReasonCode, Role,
};
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_gate::work::{approvals_state, configure, record_approval, set_directory};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}
fn now() -> u64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    d.unwrap().as_secs()
}
fn signed(k: &Probe, e: Result<Event, impl std::fmt::Debug>) -> String {
    encode(&sign(k, &e.unwrap()).unwrap()).unwrap()
}
/// Puts an event into the ledger under a right checkpoint, as the program of its version did.
fn put(dir: &Path, payload: &str, label: &str, at: u64) {
    let record = encode_record(payload, Some(label)).unwrap();
    let seed = std::fs::read_to_string(dir.join("platinum.key")).unwrap();
    let key = Probe::from_signing_key_hex(seed.trim()).unwrap();
    entropa_nodecore::append_record_v2(dir, "approvals", &key, &record, at).unwrap();
}
/// Every file under `dir`, with its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let (mut dirs, mut v) = (vec![dir.to_path_buf()], Vec::new());
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                v.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    v.sort();
    v
}
/// Gives `event` to `program work approve`: its exit code, what it printed, and whether a file changed.
fn give(program: &str, dir: &Path, event: &str) -> (i32, String, bool) {
    let before = files(dir);
    let mut c = Command::new(program)
        .args(["work", "approve", "--dir", dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // a program that refuses before it reads closes the pipe
    let _ = c.stdin.take().unwrap().write_all(event.as_bytes());
    let o = c.wait_with_output().unwrap();
    let said = [o.stdout, o.stderr].concat();
    let said = String::from_utf8_lossy(&said).trim().replace('\n', " / ");
    (o.status.code().unwrap(), said, files(dir) != before)
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
#[ignore = "needs programs of earlier builds, named in OLDER_PROGRAMS"]
fn op1_what_an_older_program_does_with_a_ledger_that_holds_an_event_of_version_3() {
    let given = std::env::var("OLDER_PROGRAMS").expect("OLDER_PROGRAMS='name=path;...'");
    for (name, program) in given.split(';').map(|p| p.split_once('=').unwrap()) {
        let t = now() - 20;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("node");
        entropa_gate::keys::init(&dir).unwrap();
        configure(&dir, &Probe::spawn().pubkey_hex(), "work-node", &[]).unwrap();
        let node = node_id(
            std::fs::read_to_string(dir.join("node.pub"))
                .unwrap()
                .trim(),
        );
        let key = |n| Probe::from_signing_key_hex(&hash(n)).unwrap();
        let (bob, human) = (key(0xb1), key(0xc1));
        let (bob_id, human_id) = (key_id(&bob.pubkey_hex()), key_id(&human.pubkey_hex()));
        let mut d = Directory::new();
        for (k, role, may_approve) in [
            (&bob, Role::Ai, vec![]),
            (&human, Role::Human, vec![ActionClass::Merge]),
        ] {
            d.add(Actor {
                pubkey_hex: k.pubkey_hex(),
                role,
                may_approve,
                may_attest_for: vec![],
                revoked_at: None,
            });
        }
        set_directory(&dir, &d).unwrap();
        let ask = |version: u8, subject: u8, at: u64| {
            let make = if version == 3 {
                Event::request_v3
            } else {
                Event::request_for_node
            };
            let class = ActionClass::Merge;
            make(&node, &bob_id, at, class, &hash(subject), "work", 3600)
        };
        let request = |e: &Event| encode(&sign(&bob, e).unwrap()).unwrap();
        // two open questions of version 2, one of them approved, and then the first event of version 3
        let (a, b) = (ask(2, 1, t), ask(2, 2, t));
        put(&dir, &request(&a), "approval.request", t);
        put(&dir, &request(&b), "approval.request", t);
        let yes = signed(
            &human,
            Event::approve_request(&a, &human_id, t + 1, None, None),
        );
        put(&dir, &yes, "approval.approve", t + 1);
        record_approval(&dir, &request(&ask(3, 9, t + 2)), t + 2).unwrap();

        println!("== {name}");
        let no = ReasonCode::NotAuthorised;
        let deny = Event::deny_request(&b, &human_id, t + 3, no, None, None);
        for (what, event) in [
            ("a denial of version 2", signed(&human, deny)),
            (
                "a use of version 2",
                signed(&bob, Event::consume_request(&a, &bob_id, t + 3)),
            ),
            ("a request of version 2", request(&ask(2, 7, t + 3))),
            ("a request of version 3", request(&ask(3, 8, t + 3))),
        ] {
            let (code, said, changed) = give(program, &dir, &event);
            let kept = if changed {
                "files changed"
            } else {
                "no file changed"
            };
            println!("{what}: exit {code}, {kept}: {said}");
            assert!(code == 0 || !changed, "{name}: refused, and wrote");
        }
        // whatever the older program added, this one opens nothing by it and goes on
        let policy = AttestationPolicy {
            accepted_for: vec![],
        };
        let state = approvals_state(&dir, now()).unwrap();
        for (subject, what) in [(1, "approved"), (2, "open")] {
            let got = check(&state, ActionClass::Merge, &hash(subject), now(), &policy);
            println!("this program, the question of version 2 that was {what}: {got:?}");
            assert_eq!(
                got,
                GateDecision::Blocked(BlockReason::OlderVersion),
                "{name}"
            );
        }
        let next = record_approval(&dir, &request(&ask(3, 6, now())), now());
        assert!(next.is_ok(), "{name}: {next:?}");
        println!("this program, a new request of version 3: recorded\n");
    }
}
