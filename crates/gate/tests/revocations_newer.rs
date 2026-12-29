//! The node's revocation list is only ever replaced by a newer one: an older list (set after a newer one, by a racing set or
//! as a replayed old file) is refused and the tokens the newer list revoked stay refused. Because every command is a new
//! process, the newest issue time accepted is kept on disk next to the list (`work-revocations.newest`); a stored value that
//! does not read refuses every set (fail closed). Test keys only; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_gate::work::{configure, configure_replace, record_work, set_revocations, WorkError};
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

const NEWEST: &str = "work-revocations.newest";
const IN_FORCE: &str = "work-revocations.bin";

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn7_an_empty_or_missing_newest_time_never_lets_an_older_list_in_the_list_in_force_has_its_own() {
    // empty: the node never writes that, so nothing is taken until it is put right
    let n = node();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    std::fs::write(n.dir.join(NEWEST), "").unwrap();
    for at in [NOW + 5, NOW + 11] {
        let e = format!(
            "{:?}",
            set_revocations(&n.dir, &empty_revocations(&n.issuer, at))
        );
        assert!(
            e.contains(NEWEST) && e.contains("put it right"),
            "{at}: {e}"
        );
    }
    assert!(bob_refused(&n));
    // missing: the list in force says how new it is
    let n = node();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    std::fs::rename(n.dir.join(NEWEST), n.dir.join("away")).unwrap();
    assert!(
        set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 9)).is_err(),
        "an older list was taken"
    );
    assert!(bob_refused(&n));
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 11)).unwrap();
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn8_a_newest_file_cut_at_a_line_never_lets_an_older_list_of_the_issuer_in_force_in() {
    // the two key ids sort either way, so both the first and the last line are the one cut in some round
    let mut cut_first = 0;
    for _ in 0..12 {
        let mut n = node();
        n.issuer = Probe::spawn();
        let subjects = [("bob", Handle::BuilderAgent)];
        configure_replace(&n.dir, &n.issuer.pubkey_hex(), AUD, &subjects).unwrap();
        set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
        let file = n.dir.join(NEWEST);
        let whole = std::fs::read_to_string(&file).unwrap();
        let mine = format!(" {}\n", NOW + 10);
        let lines: Vec<&str> = whole.split_inclusive('\n').collect();
        assert_eq!(lines.len(), 2);
        cut_first += usize::from(lines[0].ends_with(&mine));
        let other: String = lines.into_iter().filter(|l| !l.ends_with(&mine)).collect();
        std::fs::write(&file, &other).unwrap();
        assert!(
            set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 9)).is_err(),
            "an older list was taken with only {other:?} kept"
        );
        assert!(bob_refused(&n));
        set_revocations(&n.dir, &revoking_bob(&n, NOW + 11)).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 2);
    }
    assert!((1..12).contains(&cut_first), "only one order was tried");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn9_a_list_in_force_that_does_not_read_can_be_replaced_only_while_the_newest_time_is_kept() {
    let n = node();
    let good = revoking_bob(&n, NOW + 10);
    set_revocations(&n.dir, &good).unwrap();
    let newest = std::fs::read(n.dir.join(NEWEST)).unwrap();
    let broken = [
        ("empty", Vec::new()),
        ("cut", good[..good.len() / 2].to_vec()),
        ("not a list", b"{}".to_vec()),
        ("an earlier time over the same signature", {
            let t = String::from_utf8(good.clone()).unwrap();
            t.replace(
                &format!("\"issued_at\":{}", NOW + 10),
                &format!("\"issued_at\":{}", NOW + 1),
            )
            .into_bytes()
        }),
    ];
    for (what, bytes) in broken {
        assert_ne!(bytes, good, "{what}");
        std::fs::write(n.dir.join(IN_FORCE), &bytes).unwrap();
        // without the newest time nothing says how old the list in force was
        std::fs::rename(n.dir.join(NEWEST), n.dir.join("away")).unwrap();
        for at in [NOW + 5, NOW + 11] {
            let e = format!(
                "{:?}",
                set_revocations(&n.dir, &empty_revocations(&n.issuer, at))
            );
            assert!(
                e.contains(IN_FORCE)
                    && e.contains("a copy of the last list the issuer issued")
                    && e.contains("would undo later revocations"),
                "{what}, {at}: {e}"
            );
        }
        assert_eq!(
            std::fs::read(n.dir.join(IN_FORCE)).unwrap(),
            bytes,
            "{what}"
        );
        // with it, an older one is refused and a current one repairs the node
        std::fs::write(n.dir.join(NEWEST), &newest).unwrap();
        assert!(
            set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 9)).is_err(),
            "{what}: an older list was taken"
        );
        set_revocations(&n.dir, &good).unwrap();
        assert!(bob_refused(&n), "{what}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn10_a_trust_file_with_an_unknown_or_repeated_field_is_not_a_trust() {
    let n = node();
    let file = n.dir.join("work-trust.json");
    let whole = std::fs::read_to_string(&file).unwrap();
    let subjects = r#""subjects":{"bob":"builder-agent"}"#;
    assert!(whole.contains(subjects), "{whole}");
    for more in [
        r#""note":"x""#,
        r#""subjects":{"mallory":"builder-agent"}"#,
        r#""audience":"another""#,
    ] {
        for text in [
            whole.replacen('{', &format!("{{{more},"), 1),
            whole.replace(subjects, &format!("{subjects},{more}")),
        ] {
            std::fs::write(&file, &text).unwrap();
            let r = set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 1));
            assert!(r.is_err(), "taken with {text}");
            let r = record_work(&n.dir, &bob(&n), &finding("f"), NOW + 2);
            assert!(r.is_err(), "recorded with {text}: {r:?}");
        }
    }
    std::fs::write(&file, &whole).unwrap();
    record_work(&n.dir, &bob(&n), &finding("f"), NOW + 2).unwrap();
}

/// A node whose newer list (it revokes bob) was set, and whose list in force was then put back by hand to an older genuine one.
fn put_back() -> (Node, String) {
    let n = node();
    let older = std::fs::read(n.dir.join("work-revocations.bin")).unwrap();
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    assert!(bob_refused(&n));
    std::fs::write(n.dir.join("work-revocations.bin"), older).unwrap();
    let newest = std::fs::read_to_string(n.dir.join("work-revocations.newest")).unwrap();
    (n, newest)
}
fn record(n: &Node, id: &str) -> Result<u64, WorkError> {
    record_work(&n.dir, &bob(n), &finding(id), NOW + 20).map(|r| r.index)
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn11_a_list_in_force_older_than_the_kept_newest_time_records_nothing() {
    let (n, _) = put_back();
    assert_eq!(
        record(&n, "f"),
        Err(WorkError::Refused("revocation_stale")),
        "an older list was put back and the revoked token records"
    );
    assert!(!n.dir.join("work").exists(), "something was recorded");
    assert!(!n.dir.join("outbox").exists(), "something waits");
    // the last list set again puts it right: the token is refused as revoked
    set_revocations(&n.dir, &revoking_bob(&n, NOW + 10)).unwrap();
    assert!(bob_refused(&n));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn12_a_kept_newest_time_that_does_not_read_records_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let (n, text) = put_back();
    let p = n.dir.join("work-revocations.newest");
    let (key, time) = text.trim_end().split_once(' ').unwrap();
    let states: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("a cut time", text.as_bytes()[..text.len() - 3].to_vec()),
        ("no line end", text.trim_end().into()),
        ("two spaces", format!("{key}  {time}\n").into()),
        ("a carriage return", format!("{key} {time}\r\n").into()),
        ("a plus sign", format!("{key} +{time}\n").into()),
        ("a leading zero", format!("{key} 0{time}\n").into()),
        ("an empty line", format!("{text}\n").into()),
        ("not text", vec![0xff, 0xfe, b'\n']),
        (
            "a later line that is older",
            format!("{text}{key} 1\n").into(),
        ),
    ];
    let refused = Err(WorkError::Refused("revocation_invalid"));
    for (what, bytes) in states {
        std::fs::write(&p, bytes).unwrap();
        assert_eq!(record(&n, "f"), refused, "{what}");
    }
    std::fs::write(&p, &text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(record(&n, "f"), refused, "writable by others");
    std::fs::rename(&p, n.dir.join("kept")).unwrap();
    std::os::unix::fs::symlink("kept", &p).unwrap();
    assert_eq!(record(&n, "f"), refused, "a link");
    std::fs::remove_file(&p).unwrap();
    std::fs::create_dir(&p).unwrap();
    assert_eq!(record(&n, "f"), refused, "a directory");
    assert!(!n.dir.join("work").exists(), "something was recorded");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn rn13_a_list_in_force_as_new_as_the_kept_time_or_newer_still_records() {
    // equal, as every set leaves it
    let n = node();
    assert_eq!(record(&n, "equal"), Ok(0));
    // a newer genuine list copied into place
    let newer = empty_revocations(&n.issuer, NOW + 15);
    std::fs::write(n.dir.join("work-revocations.bin"), newer).unwrap();
    assert_eq!(record(&n, "newer"), Ok(1));
    // a node set up before the times were kept has no such file, and records as it did (KNOWN-LIMITS)
    std::fs::remove_file(n.dir.join("work-revocations.newest")).unwrap();
    assert_eq!(record(&n, "no-file"), Ok(2));
}
