//! The node's revocation list is only ever replaced by a newer one: an older list (set after a newer one, by a racing set or
//! as a replayed old file) is refused and the tokens the newer list revoked stay refused. Because every command is a new
//! process, the newest issue time accepted is kept on disk next to the list (`work-revocations.newest`); a stored value that
//! does not read refuses every set (fail closed). Test keys only; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_gate::work::{configure, record_work, set_revocations, WorkError};
use entropa_ledger::Handle;
use entropa_tokens::{empty_revocations, issue_a, issue_revocations, Claims, Reason, Tier};
use std::path::PathBuf;

const NOW: u64 = 1_800_000_000;
const AUD: &str = "work-node-1";
const BOB: u32 = 2;

struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    issuer: Probe,
}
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
    Node { _t: t, dir, issuer }
}
fn bob(n: &Node) -> Vec<u8> {
    issue_a(
        &n.issuer,
        &Claims {
            token_id: format!("{BOB:032x}"),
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
    .unwrap()
}
fn revoking_bob(n: &Node, at: u64) -> Vec<u8> {
    issue_revocations(
        &n.issuer,
        at,
        &[(format!("{BOB:032x}"), at, Reason::Compromise)],
    )
}
fn finding(id: &str) -> String {
    format!(r#"{{"event":"finding","finding_id":"{id}","severity":"low"}}"#)
}
fn bob_refused(n: &Node) -> bool {
    matches!(
        record_work(&n.dir, &bob(n), &finding("f"), NOW + 20),
        Err(WorkError::Refused("revoked"))
    )
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn1_an_older_list_set_after_a_newer_one_is_refused_and_the_token_stays_revoked() {
    let n = node();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    assert!(bob_refused(&n));
    assert!(
        set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 5)).is_err(),
        "an older list replaced a newer one"
    );
    assert!(bob_refused(&n), "the older list un-revoked the token");
    // the same list again, or a newer one, is still taken
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 11)).unwrap();
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn2_two_racing_sets_end_with_the_newer_list_in_force_whatever_the_order() {
    for round in 0..30 {
        let n = node();
        let newer = revoking_bob(&n, NOW + 10);
        let older = empty_revocations(&n.issuer, NOW + 5);
        let (d1, d2) = (n.dir.clone(), n.dir.clone());
        let (a, b) = (newer.clone(), older.clone());
        let t1 = std::thread::spawn(move || set_revocations(&d1, &a));
        let t2 = std::thread::spawn(move || set_revocations(&d2, &b));
        let _ = (t1.join().unwrap(), t2.join().unwrap());
        assert_eq!(
            std::fs::read(n.dir.join("work-revocations.bin")).unwrap(),
            newer,
            "round {round}: the older list is in force"
        );
        assert!(bob_refused(&n), "round {round}: the token is not revoked");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn3_a_replayed_old_list_file_is_refused() {
    let n = node();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    let old = std::fs::read(n.dir.join("work-revocations.bin.prev-1")).unwrap();
    assert!(
        set_revocations(&n.dir, &old).is_err(),
        "the replayed old list was taken"
    );
    assert!(bob_refused(&n));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn4_a_stored_newest_time_that_does_not_read_refuses_every_set() {
    let n = node();
    std::fs::write(n.dir.join("work-revocations.newest"), b"not a time\n").unwrap();
    assert!(
        set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).is_err(),
        "a set went ahead with an unreadable stored time"
    );
}

/// A list naming the issuer's key id over another key's signature: what anyone who has seen one genuine list can write.
fn forged(n: &Node, at: u64) -> Vec<u8> {
    let other = Probe::spawn();
    let text = |k: &Probe| String::from_utf8(empty_revocations(k, at)).unwrap();
    let (mine, real) = (text(&other), text(&n.issuer));
    let kid = |s: &str| {
        let rest = s.split("\"key_id\":\"").nth(1).unwrap();
        rest.split('"').next().unwrap().to_string()
    };
    mine.replace(&kid(&mine), &kid(&real)).into_bytes()
}
/// The list in force and the stored newest time.
fn stored(n: &Node) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(n.dir.join("work-revocations.bin")).unwrap(),
        std::fs::read(n.dir.join("work-revocations.newest")).unwrap(),
    )
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn5_a_list_the_configured_issuer_did_not_sign_is_refused_and_changes_nothing() {
    let n = node();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    let before = stored(&n);
    for (what, list) in [
        ("a forged signature", forged(&n, NOW + 11)),
        ("a forged far-future time", forged(&n, u64::MAX / 2)),
        (
            "another issuer's own list",
            empty_revocations(&Probe::spawn(), NOW + 11),
        ),
    ] {
        assert!(set_revocations(&n.dir, &list).is_err(), "{what} was taken");
        assert_eq!(stored(&n), before, "{what} changed what is stored");
        assert!(bob_refused(&n), "{what}: the token is not revoked");
    }
    // a later genuine list is still taken, and an older genuine one still refused
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 12)).unwrap();
    assert!(
        set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 11)).is_err(),
        "a rollback to an older genuine list was taken"
    );
    assert!(bob_refused(&n));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn6_a_cut_newest_time_never_lets_an_older_list_back_in_and_the_refusal_says_what_to_do() {
    let n = node();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    assert!(bob_refused(&n));
    let file = n.dir.join("work-revocations.newest");
    let whole = std::fs::read(&file).unwrap();
    let mut wrong = Vec::new();
    let odd: Vec<Vec<u8>> = (1..whole.len())
        .map(|k| whole[..k].to_vec())
        .chain([
            [&whole[..whole.len() - 1], b"\r\n"].concat(),
            [&whole[..], b"\n"].concat(),
        ])
        .collect();
    for text in odd {
        std::fs::write(&file, &text).unwrap();
        // the list from before bob was revoked: genuine, and older
        match set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 5)) {
            Ok(()) => wrong.push(format!(
                "taken with {:?}",
                String::from_utf8_lossy(&text[17.min(text.len())..])
            )),
            Err(e) => {
                let e = format!("{e:?}");
                if !(e.contains("work-revocations.newest") && e.contains("list in force")) {
                    wrong.push(e);
                }
            }
        }
        assert!(bob_refused(&n) || !wrong.is_empty());
    }
    assert!(
        wrong.is_empty(),
        "{} wrong: {:#?}",
        wrong.len(),
        &wrong[..wrong.len().min(6)]
    );
    // put right again, the node goes on
    std::fs::write(&file, &whole).unwrap();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 11)).unwrap();
}
