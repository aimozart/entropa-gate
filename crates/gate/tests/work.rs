//! Work records on the node: a writer's token decides which event types it may record; the event has closed codes, ids, hashes and
//! counts only; the ledger verifies offline from a copy, a changed byte fails, and a later copy must extend the one verified before.
//! Approvals given on a keyless human's word are recorded only for publish, merge and deploy. Test keys only; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod in_version_3;
use entropa_approvals::{
    check, encode as encode_approval, sign as sign_approval, ActionClass, Actor, AttestationPolicy,
    Body, Directory, Event as ApprovalEvent, GateDecision, Role,
};
use entropa_core::Probe;
use entropa_gate::work::{
    approvals_state, configure, configure_replace, export_work, outbox_pending, outbox_status,
    read_approvals, read_work, record_approval, record_work, replay_outbox, set_directory,
    set_revocations, verify_extends, verify_work, WorkError, EVENT_TYPES,
};
use entropa_ledger::{Handle, Severity, WorkCode};
use entropa_tokens::{empty_revocations, issue_a, issue_revocations, Claims, Reason, Tier};
use in_version_3::InVersion3;
use std::path::{Path, PathBuf};

const NOW: u64 = 1_800_000_000;
const AUD: &str = "work-node-1";
const C1: &str = "1111111111111111111111111111111111111111";
const C2: &str = "2222222222222222222222222222222222222222";
const H1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const H2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The reviewing side's types and the building side's types.
const A_TYPES: [&str; 6] = [
    "finding",
    "pr_merged",
    "pr_opened",
    "sealed_run",
    "site_released",
    "stage_accepted",
];
const B_TYPES: [&str; 4] = ["finding", "green_commit", "red_commit", "test_run"];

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
        &[
            ("alice", Handle::OrchestratorAgent),
            ("bob", Handle::BuilderAgent),
        ],
    )
    .unwrap();
    set_revocations(&dir, &empty_revocations(&issuer, NOW)).unwrap();
    Node { _t: t, dir, issuer }
}
fn token_full(
    issuer: &Probe,
    n: u32,
    subject: &str,
    types: &[&str],
    aud: &str,
    expiry: u64,
) -> Vec<u8> {
    let mut actions: Vec<String> = types.iter().map(|t| format!("record:{t}")).collect();
    actions.sort();
    issue_a(
        issuer,
        &Claims {
            token_id: format!("{n:032x}"),
            subject: subject.into(),
            tier: Tier::T1,
            corpora: vec![],
            actions,
            spend_cap: 0,
            rate_cap: 120,
            not_before: NOW - 60,
            expiry,
            audience: aud.into(),
            parent: None,
        },
    )
    .unwrap()
}
fn alice(n: &Node) -> Vec<u8> {
    token_full(&n.issuer, 1, "alice", &A_TYPES, AUD, NOW + 86_400)
}
fn bob(n: &Node) -> Vec<u8> {
    token_full(&n.issuer, 2, "bob", &B_TYPES, AUD, NOW + 86_400)
}
/// One valid request of each type.
fn req(t: &str) -> String {
    match t {
        "stage_accepted" => {
            format!(r#"{{"event":"stage_accepted","stage_id":"s12-a1","commit":"{C1}"}}"#)
        }
        "pr_opened" => format!(r#"{{"event":"pr_opened","pr":18,"head_commit":"{C1}"}}"#),
        "pr_merged" => format!(r#"{{"event":"pr_merged","pr":18,"merge_commit":"{C2}"}}"#),
        "site_released" => {
            format!(r#"{{"event":"site_released","site_sha256":"{H1}","commit":"{C1}"}}"#)
        }
        "red_commit" => format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":3,"total":11}}"#
        ),
        "green_commit" => format!(
            r#"{{"event":"green_commit","commit":"{C2}","red_commit":"{C1}","passed":11,"failed":0}}"#
        ),
        "test_run" => format!(
            r#"{{"event":"test_run","commit":"{C2}","cmd_sha256":"{H2}","passed":540,"failed":0,"ignored":5}}"#
        ),
        "sealed_run" => format!(
            r#"{{"event":"sealed_run","set_sha256":"{H1}","report_sha256":"{H2}","commit":"{C1}"}}"#
        ),
        "finding" => r#"{"event":"finding","finding_id":"f-1","severity":"medium"}"#.to_string(),
        _ => panic!("{t}"),
    }
}
fn refused(r: Result<entropa_gate::work::WorkReceipt, WorkError>) -> &'static str {
    match r {
        Err(WorkError::Refused(c)) => c,
        other => panic!("expected a refusal, got {other:?}"),
    }
}
fn records(n: &Node) -> String {
    verify_work(&n.dir).unwrap()
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t1_the_building_token_cannot_write_the_reviewing_types_and_nothing_is_written() {
    let n = node();
    for t in [
        "stage_accepted",
        "pr_opened",
        "pr_merged",
        "site_released",
        "sealed_run",
    ] {
        assert_eq!(
            refused(record_work(&n.dir, &bob(&n), &req(t), NOW)),
            "action_not_allowed",
            "{t}"
        );
    }
    assert!(records(&n).starts_with("OK records=0 "), "{}", records(&n));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t2_the_reviewing_token_cannot_write_the_building_types_and_nothing_is_written() {
    let n = node();
    for t in ["red_commit", "green_commit", "test_run"] {
        assert_eq!(
            refused(record_work(&n.dir, &alice(&n), &req(t), NOW)),
            "action_not_allowed",
            "{t}"
        );
    }
    assert!(records(&n).starts_with("OK records=0 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t3_expired_other_audience_unknown_issuer_revoked_and_unknown_subject_tokens_are_refused() {
    let n = node();
    let r = req("red_commit");
    let expired = token_full(&n.issuer, 3, "bob", &B_TYPES, AUD, NOW);
    assert_eq!(refused(record_work(&n.dir, &expired, &r, NOW)), "expired");
    let other_aud = token_full(&n.issuer, 4, "bob", &B_TYPES, "another-node", NOW + 600);
    assert_eq!(
        refused(record_work(&n.dir, &other_aud, &r, NOW)),
        "wrong_audience"
    );
    let stranger = Probe::spawn();
    let foreign = token_full(&stranger, 5, "bob", &B_TYPES, AUD, NOW + 600);
    assert_eq!(
        refused(record_work(&n.dir, &foreign, &r, NOW)),
        "unknown_key"
    );
    let nobody = token_full(&n.issuer, 6, "carol", &B_TYPES, AUD, NOW + 600);
    assert_eq!(
        refused(record_work(&n.dir, &nobody, &r, NOW)),
        "unknown_subject"
    );
    set_revocations(
        &n.dir,
        &issue_revocations(
            &n.issuer,
            NOW,
            &[(format!("{:032x}", 2), NOW, Reason::Compromise)],
        ),
    )
    .unwrap();
    assert_eq!(refused(record_work(&n.dir, &bob(&n), &r, NOW)), "revoked");
    assert!(records(&n).starts_with("OK records=0 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t4_malformed_events_are_refused_bad_event() {
    let n = node();
    let bad = [
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":3,"total":11,"extra":1}}"#
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":3,"total":11,"note":"text"}}"#
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{}","branch_sha256":"{H1}","failing":3,"total":11}}"#,
            &C1[..39]
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{}","branch_sha256":"{H1}","failing":3,"total":11}}"#,
            "A".repeat(40)
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":-3,"total":11}}"#
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":3.5,"total":11}}"#
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch":"main","failing":3,"total":11}}"#
        ),
        format!(r#"{{"event":"red_commit","commit":"{C1}","failing":3,"total":11}}"#),
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":12,"total":11}}"#
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","commit":"{C2}","branch_sha256":"{H1}","failing":3,"total":11}}"#
        ),
        r#"{"event":"finding","finding_id":"f-1","severity":"urgent"}"#.to_string(),
        r#"{"event":"finding","finding_id":"has space","severity":"low"}"#.to_string(),
        "not json".to_string(),
    ];
    for b in &bad {
        assert_eq!(
            refused(record_work(&n.dir, &bob(&n), b, NOW)),
            "bad_event",
            "{b}"
        );
    }
    assert!(records(&n).starts_with("OK records=0 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t5_an_event_type_outside_the_closed_list_is_refused_and_the_list_is_exactly_nine() {
    let n = node();
    for t in ["deploy", "merge", "", "RED_COMMIT"] {
        let r = format!(r#"{{"event":"{t}","commit":"{C1}"}}"#);
        assert_eq!(
            refused(record_work(&n.dir, &bob(&n), &r, NOW)),
            "unknown_event",
            "{t}"
        );
    }
    let mut want: Vec<&str> = WorkCode::ALL.iter().map(|c| c.as_str()).collect();
    want.sort();
    let mut got = EVENT_TYPES.to_vec();
    got.sort();
    assert_eq!(got, want);
    assert_eq!(got.len(), 9);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t6_a_red_then_a_green_commit_verify_and_the_ledger_holds_no_token_or_name() {
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    record_work(&n.dir, &b, &req("green_commit"), NOW + 1).unwrap();
    assert!(
        records(&n).starts_with("OK records=2 checkpoints=2"),
        "{}",
        records(&n)
    );
    let mut all = Vec::new();
    for e in walk(&n.dir.join("work")) {
        all.extend(std::fs::read(e).unwrap());
    }
    let text = String::from_utf8_lossy(&all);
    let token_sig = String::from_utf8_lossy(&b);
    assert!(
        !text.contains(token_sig.as_ref()),
        "the token is not stored"
    );
    assert!(!text.contains("main"), "no branch name");
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}
/// A node with three bob records, exported.
fn exported() -> (Node, PathBuf) {
    let n = node();
    let b = bob(&n);
    for (i, t) in ["red_commit", "green_commit", "test_run"]
        .iter()
        .enumerate()
    {
        record_work(&n.dir, &b, &req(t), NOW + i as u64).unwrap();
    }
    let out = n.dir.parent().unwrap().join("export");
    export_work(&n.dir, &out).unwrap();
    (n, out)
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t7_tamper_a_byte_in_a_record_or_a_checkpoint_a_dropped_or_swapped_record_each_fail() {
    let (n, out) = exported();
    assert!(verify_work(&out)
        .unwrap()
        .starts_with("OK records=3 checkpoints=3"));
    let lines = |p: &Path| -> Vec<String> {
        std::fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    };
    let rec = |d: &Path| d.join("work/records.log");
    let cps = |d: &Path| d.join("work/checkpoints.log");
    let base = n.dir.parent().unwrap();
    let mut cases: Vec<(&str, PathBuf)> = Vec::new();
    // one byte inside a record body
    let d = base.join("t-record");
    copy_dir(&out, &d);
    let mut l = lines(&rec(&d));
    let mid = l[1].len() / 2;
    let c = l[1].as_bytes()[mid];
    l[1].replace_range(mid..mid + 1, if c == b'a' { "b" } else { "a" });
    std::fs::write(rec(&d), l.join("\n") + "\n").unwrap();
    cases.push(("record byte", d));
    // one byte inside a checkpoint signature
    let d = base.join("t-cp");
    copy_dir(&out, &d);
    let mut l = lines(&cps(&d));
    let at = l[2].rfind("\"sig").unwrap() + 20;
    let c = l[2].as_bytes()[at];
    l[2].replace_range(at..at + 1, if c == b'0' { "1" } else { "0" });
    std::fs::write(cps(&d), l.join("\n") + "\n").unwrap();
    cases.push(("checkpoint byte", d));
    // the last record dropped
    let d = base.join("t-drop");
    copy_dir(&out, &d);
    let l = lines(&rec(&d));
    std::fs::write(rec(&d), l[..2].join("\n") + "\n").unwrap();
    cases.push(("dropped record", d));
    // two records swapped
    let d = base.join("t-swap");
    copy_dir(&out, &d);
    let mut l = lines(&rec(&d));
    l.swap(0, 1);
    std::fs::write(rec(&d), l.join("\n") + "\n").unwrap();
    cases.push(("swapped records", d));
    for (what, d) in &cases {
        assert!(verify_work(d).is_err(), "{what} must fail verification");
    }
    assert!(
        verify_work(&out).unwrap().starts_with("OK records=3"),
        "the untouched copy still verifies"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t8_the_export_holds_no_private_key() {
    let (n, out) = exported();
    let key = std::fs::read(n.dir.join("platinum.key")).unwrap();
    for f in walk(&out) {
        assert_ne!(f.file_name().unwrap(), "platinum.key");
        let b = std::fs::read(&f).unwrap();
        assert!(
            !b.windows(key.len().min(64))
                .any(|w| w == &key[..key.len().min(64)]),
            "{}",
            f.display()
        );
    }
}

/// The approvals directory: the reviewer (alice's key) may attest for a keyless human, who may approve publish, merge, deploy and
/// delete; bob requests.
struct Appr {
    alice: Probe,
    bob: Probe,
    human: String,
    alice_id: String,
    bob_id: String,
}
fn appr_dir(n: &Node, human_key: Option<&Probe>, attest: bool) -> Appr {
    let alice = Probe::from_signing_key_hex(&"0a".repeat(32)).unwrap();
    let bob = Probe::from_signing_key_hex(&"0b".repeat(32)).unwrap();
    let mut d = Directory::new();
    let classes = vec![
        ActionClass::Publish,
        ActionClass::Merge,
        ActionClass::Deploy,
        ActionClass::Delete,
        ActionClass::Spend,
        ActionClass::CredentialsChange,
    ];
    let human = match human_key {
        None => {
            let id = d.add_keyless_human("principal");
            d.actors.get_mut(&id).unwrap().may_approve = classes.clone();
            id
        }
        Some(k) => d.add(Actor {
            pubkey_hex: k.pubkey_hex(),
            role: Role::Human,
            may_approve: classes.clone(),
            may_attest_for: vec![],
            revoked_at: None,
        }),
    };
    let alice_id = d.add(Actor {
        pubkey_hex: alice.pubkey_hex(),
        role: Role::Ai,
        may_approve: vec![],
        may_attest_for: if attest { vec![human.clone()] } else { vec![] },
        revoked_at: None,
    });
    let bob_id = d.add(Actor {
        pubkey_hex: bob.pubkey_hex(),
        role: Role::Ai,
        may_approve: vec![],
        may_attest_for: vec![],
        revoked_at: None,
    });
    set_directory(&n.dir, &d).unwrap();
    Appr {
        alice,
        bob,
        human,
        alice_id,
        bob_id,
    }
}
/// The id of the test node, as an approval request names it.
fn node_id_of(n: &Node) -> String {
    entropa_approvals::node_id(
        std::fs::read_to_string(n.dir.join("node.pub"))
            .unwrap()
            .trim(),
    )
}
fn signed(k: &Probe, e: &ApprovalEvent) -> String {
    encode_approval(&sign_approval(k, e).unwrap()).unwrap()
}
/// bob asks for `class` on subject H1; returns the request id.
fn ask(n: &Node, a: &Appr, class: ActionClass, ts: u64) -> String {
    let e = ApprovalEvent::request_v3(&node_id_of(n), &a.bob_id, ts, class, H1, "work", 3600);
    record_approval(&n.dir, &signed(&a.bob, &e), ts).unwrap();
    e.request_id
}
fn attested(n: &Node, a: &Appr, rid: &str, ts: u64) -> Result<u64, WorkError> {
    let e = ApprovalEvent::approve(&a.alice_id, ts, rid, Some(&a.human), None).v3();
    record_approval(&n.dir, &signed(&a.alice, &e), ts)
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t9_an_attested_approval_for_publish_is_recorded_as_attested_and_opens_nothing() {
    let n = node();
    let a = appr_dir(&n, None, true);
    let rid = ask(&n, &a, ActionClass::Publish, NOW);
    attested(&n, &a, &rid, NOW + 1).expect("recorded");
    let evs = read_approvals(&n.dir).unwrap();
    assert_eq!(evs.len(), 2);
    match &evs[1].event.body {
        Body::Approve { on_behalf_of, .. } => {
            assert_eq!(on_behalf_of.as_deref(), Some(a.human.as_str()))
        }
        other => panic!("{other:?}"),
    }
    let st = approvals_state(&n.dir, NOW + 2).unwrap();
    assert!(st.rejected.is_empty(), "{:?}", st.rejected);
    // recording opens nothing: the gate never accepts an attestation for a hard-rule class
    assert!(matches!(
        check(
            &st,
            ActionClass::Publish,
            H1,
            NOW + 2,
            &AttestationPolicy {
                accepted_for: vec![ActionClass::Publish]
            }
        ),
        GateDecision::Blocked(_)
    ));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t14_an_attested_approval_for_delete_spend_or_credentials_is_refused_and_not_written() {
    let n = node();
    let a = appr_dir(&n, None, true);
    for class in [
        ActionClass::Delete,
        ActionClass::Spend,
        ActionClass::CredentialsChange,
    ] {
        let rid = ask(&n, &a, class, NOW);
        assert_eq!(
            attested(&n, &a, &rid, NOW + 1),
            Err(WorkError::Refused("attestation_not_permitted")),
            "{class:?}"
        );
    }
    assert_eq!(
        read_approvals(&n.dir).unwrap().len(),
        3,
        "only the three requests are recorded"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t9b_after_the_human_has_a_key_and_the_grant_is_removed_a_new_attestation_is_refused() {
    let n = node();
    let a = appr_dir(&n, None, true);
    let r1 = ask(&n, &a, ActionClass::Merge, NOW);
    attested(&n, &a, &r1, NOW + 1).unwrap();
    let human_key = Probe::from_signing_key_hex(&"0c".repeat(32)).unwrap();
    let a2 = appr_dir(&n, Some(&human_key), false);
    let r2 = ask(&n, &a2, ActionClass::Merge, NOW + 2);
    let e = ApprovalEvent::approve(&a2.alice_id, NOW + 3, &r2, Some(&a.human), None).v3();
    assert_eq!(
        record_approval(&n.dir, &signed(&a2.alice, &e), NOW + 3),
        Err(WorkError::Refused("attestation_not_permitted"))
    );
    assert_eq!(
        read_approvals(&n.dir).unwrap().len(),
        3,
        "the earlier attested approval stays recorded"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t10_an_approval_signed_by_the_humans_own_key_is_recorded_and_a_changed_byte_is_refused() {
    let n = node();
    let human_key = Probe::from_signing_key_hex(&"0c".repeat(32)).unwrap();
    let a = appr_dir(&n, Some(&human_key), false);
    let rid = ask(&n, &a, ActionClass::Delete, NOW);
    let e = ApprovalEvent::approve(&a.human, NOW + 1, &rid, None, None).v3();
    let good = signed(&human_key, &e);
    let mut bad = good.clone();
    let at = bad.rfind("\"sig\"").unwrap() + 12;
    let c = bad.as_bytes()[at];
    bad.replace_range(at..at + 1, if c == b'0' { "1" } else { "0" });
    assert_eq!(
        record_approval(&n.dir, &bad, NOW + 1),
        Err(WorkError::Refused("bad_signature"))
    );
    record_approval(&n.dir, &good, NOW + 1).expect("the human's own signature is recorded");
    let st = approvals_state(&n.dir, NOW + 2).unwrap();
    assert!(matches!(
        check(
            &st,
            ActionClass::Delete,
            H1,
            NOW + 2,
            &AttestationPolicy {
                accepted_for: vec![]
            }
        ),
        GateDecision::Allowed {
            attested: false,
            ..
        }
    ));
}

/// The ledger files in `dir` made read-only, with their modes as they were. Since the writer's lock file is kept between
/// opens, a read-only ledger directory alone no longer stops an append into its files, which already exist.
#[cfg(unix)]
fn ledger_files_read_only(dir: &Path) -> Vec<(PathBuf, u32)> {
    use std::os::unix::fs::PermissionsExt;
    let mut was = Vec::new();
    for f in ["records.log", "checkpoints.log"] {
        let p = dir.join(f);
        if let Ok(m) = std::fs::metadata(&p) {
            was.push((p.clone(), m.permissions().mode()));
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
    }
    was
}
/// Put back the modes `ledger_files_read_only` changed.
#[cfg(unix)]
fn ledger_files_restore(was: Vec<(PathBuf, u32)>) {
    use std::os::unix::fs::PermissionsExt;
    for (p, mode) in was {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t11_when_the_ledger_cannot_be_written_the_event_waits_in_the_outbox_and_is_appended_once() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    let w = n.dir.join("work");
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o500)).unwrap();
    let was = ledger_files_read_only(&w);
    let r = record_work(&n.dir, &b, &req("green_commit"), NOW + 1);
    ledger_files_restore(was);
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(r, Err(WorkError::Queued));
    assert_eq!(outbox_pending(&n.dir), 1);
    assert!(records(&n).starts_with("OK records=1 "));
    assert_eq!(replay_outbox(&n.dir, NOW + 2), Ok(1));
    assert_eq!(replay_outbox(&n.dir, NOW + 3), Ok(0));
    assert_eq!(outbox_pending(&n.dir), 0);
    assert!(records(&n).starts_with("OK records=2 "));
    assert_eq!(
        walk(&n.dir.join("outbox/done")).len(),
        1,
        "the replayed event is kept in done/, never deleted"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t12_a_time_more_than_five_minutes_ahead_is_refused_and_a_past_time_is_kept() {
    let n = node();
    let b = bob(&n);
    let ahead = format!(
        r#"{{"event":"finding","finding_id":"f-2","severity":"low","ts":{}}}"#,
        NOW + 301
    );
    assert_eq!(refused(record_work(&n.dir, &b, &ahead, NOW)), "clock_ahead");
    let past = format!(
        r#"{{"event":"finding","finding_id":"f-3","severity":"high","ts":{}}}"#,
        NOW - 86_400
    );
    record_work(&n.dir, &b, &past, NOW).unwrap();
    let w = read_work(&n.dir).unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].1.severity, Some(Severity::High));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t13_the_work_module_has_no_network_code() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/work.rs")).unwrap();
    for w in [
        "std::net",
        "TcpStream",
        "UdpSocket",
        "reqwest",
        "hyper",
        "ureq",
        "http://",
        "https://",
    ] {
        assert!(!src.contains(w), "{w}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t15_each_record_shows_which_subject_wrote_it_and_as_which_handle() {
    let n = node();
    record_work(&n.dir, &alice(&n), &req("stage_accepted"), NOW).unwrap();
    record_work(&n.dir, &bob(&n), &req("red_commit"), NOW + 1).unwrap();
    record_work(&n.dir, &alice(&n), &req("finding"), NOW + 2).unwrap();
    let w = read_work(&n.dir).unwrap();
    let got: Vec<(Handle, &str, WorkCode, String)> = w
        .iter()
        .map(|(h, m)| (*h, m.subject.as_str(), m.event, m.token_id.clone()))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                Handle::OrchestratorAgent,
                "alice",
                WorkCode::StageAccepted,
                format!("{:032x}", 1)
            ),
            (
                Handle::BuilderAgent,
                "bob",
                WorkCode::RedCommit,
                format!("{:032x}", 2)
            ),
            (
                Handle::OrchestratorAgent,
                "alice",
                WorkCode::Finding,
                format!("{:032x}", 1)
            ),
        ]
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t16_a_later_copy_must_extend_the_root_verified_before() {
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    let r2 = record_work(&n.dir, &b, &req("green_commit"), NOW + 1).unwrap();
    record_work(&n.dir, &b, &req("test_run"), NOW + 2).unwrap();
    assert!(verify_extends(&n.dir, r2.size, &r2.root).is_ok());
    let mut wrong = r2.root.clone();
    wrong.replace_range(0..1, if wrong.starts_with('0') { "1" } else { "0" });
    assert!(verify_extends(&n.dir, r2.size, &wrong).is_err());
    assert!(
        verify_extends(&n.dir, 4, &r2.root).is_err(),
        "a size past the ledger"
    );
    // a different history of the same length
    let other = node();
    let ob = bob(&other);
    record_work(&other.dir, &ob, &req("test_run"), NOW).unwrap();
    record_work(&other.dir, &ob, &req("green_commit"), NOW + 1).unwrap();
    record_work(&other.dir, &ob, &req("red_commit"), NOW + 2).unwrap();
    assert!(verify_extends(&other.dir, r2.size, &r2.root).is_err());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t17_an_approval_that_cannot_be_written_is_a_plain_error_and_never_queued_without_a_file() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let a = appr_dir(&n, None, true);
    let rid = ask(&n, &a, ActionClass::Publish, NOW);
    let ap = n.dir.join("approvals");
    std::fs::set_permissions(&ap, std::fs::Permissions::from_mode(0o500)).unwrap();
    let was = ledger_files_read_only(&ap);
    let r = attested(&n, &a, &rid, NOW + 1);
    ledger_files_restore(was);
    std::fs::set_permissions(&ap, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        outbox_pending(&n.dir),
        0,
        "an approval is never put in the work outbox"
    );
    assert!(
        matches!(r, Err(WorkError::Io(_))),
        "nothing queued it, so it must not say Queued: {r:?}"
    );
    assert_eq!(
        read_approvals(&n.dir).unwrap().len(),
        1,
        "nothing was written"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t18_a_replay_whose_move_to_done_fails_does_not_append_the_event_twice() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    let w = n.dir.join("work");
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o500)).unwrap();
    let was = ledger_files_read_only(&w);
    let r = record_work(&n.dir, &b, &req("green_commit"), NOW + 1);
    ledger_files_restore(was);
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(r, Err(WorkError::Queued));
    let done = n.dir.join("outbox/done");
    std::fs::set_permissions(&done, std::fs::Permissions::from_mode(0o500)).unwrap();
    let first = replay_outbox(&n.dir, NOW + 2);
    std::fs::set_permissions(&done, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        first.is_err(),
        "the move to done/ failed, so the replay reports it: {first:?}"
    );
    let _ = replay_outbox(&n.dir, NOW + 3);
    assert_eq!(outbox_pending(&n.dir), 0);
    assert!(
        records(&n).starts_with("OK records=2 "),
        "two events, two records: {}",
        records(&n)
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t19_a_ledger_holding_the_same_work_event_twice_does_not_verify() {
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    // the same signed fields appended again with the node's own key, as a replay that appended twice would leave them
    let seed = std::fs::read_to_string(n.dir.join("platinum.key")).unwrap();
    let probe = Probe::from_signing_key_hex(seed.trim()).unwrap();
    let store = entropa_ledger::FileStore::open_read_only(&n.dir.join("work")).unwrap();
    let rec = entropa_ledger::LedgerStore::record(&store, 0).unwrap();
    let (payload, _) = entropa_core::transparency_log::decode_record(&rec).unwrap();
    let fields = entropa_ledger::decode_event(&payload).unwrap().fields;
    drop(store);
    entropa_nodecore::append_v2(&n.dir, "work", &probe, &fields).unwrap();
    assert!(
        verify_work(&n.dir).is_err(),
        "a duplicate must not verify as two events"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t20_the_same_event_by_the_same_writer_at_the_same_time_is_refused_as_a_duplicate() {
    let n = node();
    let b = bob(&n);
    let e = format!(
        r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":3,"total":11,"ts":{NOW}}}"#
    );
    record_work(&n.dir, &b, &e, NOW).unwrap();
    assert_eq!(
        refused(record_work(&n.dir, &b, &e, NOW + 1)),
        "duplicate_event"
    );
    assert!(records(&n).starts_with("OK records=1 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t21_a_gap_in_the_outbox_numbers_is_tolerated_and_a_queued_event_is_never_written_over() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    let w = n.dir.join("work");
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o500)).unwrap();
    let was = ledger_files_read_only(&w);
    let first = record_work(&n.dir, &b, &req("green_commit"), NOW + 1);
    let out = n.dir.join("outbox");
    let only: Vec<_> = std::fs::read_dir(&out)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    assert_eq!(only.len(), 1);
    // a gap: the one waiting event now carries a later number than the count of events gives
    std::fs::rename(&only[0], out.join("00000003.json")).unwrap();
    let before = std::fs::read(out.join("00000003.json")).unwrap();
    let second = record_work(&n.dir, &b, &req("test_run"), NOW + 2);
    let third = record_work(&n.dir, &b, &req("finding"), NOW + 3);
    ledger_files_restore(was);
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(first, Err(WorkError::Queued));
    assert_eq!(second, Err(WorkError::Queued), "a gap is tolerated");
    assert_eq!(third, Err(WorkError::Queued), "a gap is tolerated");
    assert_eq!(
        std::fs::read(out.join("00000003.json")).unwrap(),
        before,
        "a waiting event is never written over"
    );
    assert_eq!(outbox_pending(&n.dir), 3);
    assert_eq!(replay_outbox(&n.dir, NOW + 4), Ok(3));
    let kinds: Vec<_> = read_work(&n.dir)
        .unwrap()
        .into_iter()
        .map(|(_, m)| m.event.as_str().to_string())
        .collect();
    assert_eq!(
        kinds,
        ["red_commit", "green_commit", "test_run", "finding"],
        "the waiting events keep the order they were queued in"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t22_a_green_commit_with_a_failed_test_is_refused_and_nothing_is_written() {
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    let e = format!(
        r#"{{"event":"green_commit","commit":"{C2}","red_commit":"{C1}","passed":11,"failed":5}}"#
    );
    assert_eq!(refused(record_work(&n.dir, &b, &e, NOW + 1)), "bad_event");
    assert!(records(&n).starts_with("OK records=1 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t23_an_outbox_entry_that_can_never_be_appended_is_set_aside_and_named_and_later_events_are_recorded(
) {
    let n = node();
    let b = bob(&n);
    let out = n.dir.join("outbox");
    std::fs::create_dir_all(out.join("done")).unwrap();
    std::fs::write(out.join("00000001.json"), b"{not json").unwrap();
    let r = record_work(&n.dir, &b, &req("red_commit"), NOW);
    assert!(r.is_ok(), "a later event is recorded: {r:?}");
    assert!(records(&n).starts_with("OK records=1 "));
    let st = outbox_status(&n.dir);
    assert_eq!(st.pending, 0);
    assert_eq!(st.stuck, vec![("00000001.json".to_string(), "malformed")]);
    assert_eq!(
        std::fs::read(out.join("stuck/00000001.json")).unwrap(),
        b"{not json",
        "the entry is kept, never deleted"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t24_with_two_writers_at_once_every_receipt_names_its_own_record_and_root() {
    let n = node();
    let b = bob(&n);
    let dir = n.dir.clone();
    let run = |side: u64| {
        let (dir, b) = (dir.clone(), b.clone());
        std::thread::spawn(move || {
            let mut got = vec![];
            for i in 0..40u64 {
                let id = format!("f-{side}-{i}");
                let e = format!(
                    r#"{{"event":"finding","finding_id":"{id}","severity":"low","ts":{}}}"#,
                    NOW - side * 1000 - i
                );
                if let Ok(r) = record_work(&dir, &b, &e, NOW) {
                    got.push((id, r));
                }
            }
            got
        })
    };
    let (a, c) = (run(1), run(2));
    let mut receipts = a.join().unwrap();
    receipts.extend(c.join().unwrap());
    let _ = replay_outbox(&n.dir, NOW);
    let all = read_work(&n.dir).unwrap();
    let mut wrong = vec![];
    for (id, r) in &receipts {
        let at = all.get(r.index as usize).and_then(|(_, m)| m.id.clone());
        if at.as_deref() != Some(id.as_str()) {
            wrong.push(format!("{id}: receipt index {} holds {at:?}", r.index));
        }
        if r.size != r.index + 1 || verify_extends(&n.dir, r.size, &r.root).is_err() {
            wrong.push(format!(
                "{id}: size {} root {} is not the ledger at that size",
                r.size, r.root
            ));
        }
    }
    assert!(!receipts.is_empty());
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t25_configure_never_replaces_silently_and_configure_replace_keeps_the_previous_trust() {
    let n = node();
    let b = bob(&n);
    let before = std::fs::read(n.dir.join("work-trust.json")).unwrap();
    let other = Probe::spawn();
    let subjects = [("bob", Handle::BuilderAgent)];
    assert!(
        configure(&n.dir, &other.pubkey_hex(), AUD, &subjects).is_err(),
        "a second configure is refused"
    );
    assert_eq!(
        std::fs::read(n.dir.join("work-trust.json")).unwrap(),
        before
    );
    record_work(&n.dir, &b, &req("red_commit"), NOW).expect("the first issuer still holds");
    configure_replace(&n.dir, &other.pubkey_hex(), AUD, &subjects).unwrap();
    assert_eq!(
        std::fs::read(n.dir.join("work-trust.json.prev-1")).unwrap(),
        before,
        "the previous trust is kept"
    );
    assert_eq!(
        refused(record_work(&n.dir, &b, &req("test_run"), NOW)),
        "unknown_key"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t26_the_trust_key_revocation_and_directory_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let _ = appr_dir(&n, None, true);
    for f in [
        "work-trust.json",
        "node.pub",
        "work-revocations.bin",
        "approvals-directory.json",
    ] {
        let mode = std::fs::metadata(n.dir.join(f))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{f}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t27_replacing_revocations_or_the_directory_keeps_the_previous_file() {
    let n = node();
    let first = std::fs::read(n.dir.join("work-revocations.bin")).unwrap();
    let newer = empty_revocations(&n.issuer, NOW + 10);
    set_revocations(&n.dir, &newer).unwrap();
    assert_eq!(
        std::fs::read(n.dir.join("work-revocations.bin")).unwrap(),
        newer
    );
    assert_eq!(
        std::fs::read(n.dir.join("work-revocations.bin.prev-1")).unwrap(),
        first
    );
    let _ = appr_dir(&n, None, true);
    let d1 = std::fs::read(n.dir.join("approvals-directory.json")).unwrap();
    let _ = appr_dir(&n, None, false);
    assert_eq!(
        std::fs::read(n.dir.join("approvals-directory.json.prev-1")).unwrap(),
        d1
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t28_a_replace_that_fails_leaves_the_old_file_intact_and_readable() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let b = bob(&n);
    let first = std::fs::read(n.dir.join("work-revocations.bin")).unwrap();
    let mode = std::fs::metadata(&n.dir).unwrap().permissions().mode();
    std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + 10));
    std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(mode)).unwrap();
    assert!(r.is_err());
    assert_eq!(
        std::fs::read(n.dir.join("work-revocations.bin")).unwrap(),
        first
    );
    record_work(&n.dir, &b, &req("red_commit"), NOW).expect("the old list still works");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t29_the_revocation_list_in_force_is_never_missing_or_empty_during_a_replace() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let n = node();
    let path = n.dir.join("work-revocations.bin");
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, p2) = (stop.clone(), path.clone());
    let reader = std::thread::spawn(move || {
        let mut bad = 0u32;
        while !s2.load(Ordering::Relaxed) {
            match std::fs::read(&p2) {
                Ok(b) if !b.is_empty() => {}
                _ => bad += 1,
            }
        }
        bad
    });
    for i in 0..200 {
        set_revocations(&n.dir, &empty_revocations(&n.issuer, NOW + i)).unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    assert_eq!(
        reader.join().unwrap(),
        0,
        "reads that found the list missing or empty"
    );
}

/// One honest event queued: the work ledger is made unwritable for one record call. Returns the outbox entry's path.
#[cfg(unix)]
fn one_queued(n: &Node) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let b = bob(n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    let w = n.dir.join("work");
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o500)).unwrap();
    let was = ledger_files_read_only(&w);
    let r = record_work(&n.dir, &b, &req("green_commit"), NOW + 1);
    ledger_files_restore(was);
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(r, Err(WorkError::Queued));
    let only: Vec<PathBuf> = std::fs::read_dir(n.dir.join("outbox"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    assert_eq!(only.len(), 1);
    only[0].clone()
}

// Unix only: makes a node key and symbolic links
#[cfg(unix)]
#[test]
fn t30_an_outbox_entry_that_is_a_link_is_never_followed() {
    let n = node();
    let entry = one_queued(&n);
    let t = tempfile::tempdir().unwrap();
    let outside = t.path().join("outside.json");
    std::fs::rename(&entry, &outside).unwrap();
    let bytes = std::fs::read(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, &entry).unwrap();
    let _ = replay_outbox(&n.dir, NOW + 2);
    assert!(
        records(&n).starts_with("OK records=1 "),
        "an event was appended through a link: {}",
        records(&n)
    );
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        bytes,
        "the link's target changed"
    );
}

// Unix only: makes a node key and symbolic links
#[cfg(unix)]
#[test]
fn t31_an_outbox_done_or_outbox_directory_that_is_a_link_is_never_used() {
    // done/ a link to a directory outside the node
    let n = node();
    let entry = one_queued(&n);
    let t = tempfile::tempdir().unwrap();
    let elsewhere = t.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let done = n.dir.join("outbox/done");
    if done.exists() {
        std::fs::remove_dir(&done).unwrap();
    }
    std::os::unix::fs::symlink(&elsewhere, &done).unwrap();
    let _ = replay_outbox(&n.dir, NOW + 2);
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "an entry was moved through a link"
    );
    assert!(entry.exists() || records(&n).starts_with("OK records=1 "));
    // outbox/ itself a link to a directory outside the node: nothing is queued there
    let n2 = node();
    let b = bob(&n2);
    record_work(&n2.dir, &b, &req("red_commit"), NOW).unwrap();
    let away = t.path().join("away");
    std::fs::create_dir(&away).unwrap();
    let out = n2.dir.join("outbox");
    if out.exists() {
        std::fs::remove_dir_all(&out).unwrap();
    }
    std::os::unix::fs::symlink(&away, &out).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let w = n2.dir.join("work");
        std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o500)).unwrap();
        let was = ledger_files_read_only(&w);
        let r = record_work(&n2.dir, &b, &req("green_commit"), NOW + 1);
        ledger_files_restore(was);
        std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.is_err());
    }
    assert_eq!(
        std::fs::read_dir(&away).unwrap().count(),
        0,
        "an event was queued through a link"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t32_an_outbox_entry_larger_than_any_event_is_set_aside_unread() {
    let n = node();
    let entry = one_queued(&n);
    // the same entry, padded with whitespace past the size of a whole event: still valid JSON, never an honest entry
    let mut text = std::fs::read(&entry).unwrap();
    text.resize(entropa_ledger::MAX_EVENT_BYTES + 1, b' ');
    std::fs::write(&entry, &text).unwrap();
    assert_eq!(replay_outbox(&n.dir, NOW + 2), Ok(0));
    assert!(records(&n).starts_with("OK records=1 "), "{}", records(&n));
    assert!(
        n.dir
            .join("outbox/stuck")
            .join(entry.file_name().unwrap())
            .exists(),
        "the entry was not set aside"
    );
}

// Unix only: makes a node key and changes permission bits
#[cfg(unix)]
#[test]
fn t33_an_outbox_others_can_write_is_refused_and_nothing_is_recorded() {
    use std::os::unix::fs::PermissionsExt;
    for (what, mode) in [("outbox", 0o777), ("outbox", 0o720), ("outbox/done", 0o707)] {
        let n = node();
        let entry = one_queued(&n);
        let d = n.dir.join(what);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = replay_outbox(&n.dir, NOW + 2);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(r, Err(WorkError::Io(_))), "{what} {mode:o}: {r:?}");
        assert!(
            records(&n).starts_with("OK records=1 "),
            "{what} {mode:o}: {}",
            records(&n)
        );
        assert!(entry.exists(), "{what} {mode:o}: the entry was moved");
    }
    // the queue path: nothing is queued into an outbox others can write
    let n = node();
    let b = bob(&n);
    record_work(&n.dir, &b, &req("red_commit"), NOW).unwrap();
    let out = n.dir.join("outbox");
    std::fs::create_dir_all(out.join("done")).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o777)).unwrap();
    let w = n.dir.join("work");
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o500)).unwrap();
    let was = ledger_files_read_only(&w);
    let r = record_work(&n.dir, &b, &req("green_commit"), NOW + 1);
    ledger_files_restore(was);
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(r, Err(WorkError::Io(_))),
        "queued into a shared outbox: {r:?}"
    );
    assert_eq!(outbox_pending(&n.dir), 0);
}

// Unix only: makes a node key and changes permission bits
#[cfg(unix)]
#[test]
fn t34_an_outbox_entry_others_can_write_is_refused_and_not_appended() {
    use std::os::unix::fs::PermissionsExt;
    for mode in [0o666, 0o620, 0o602] {
        let n = node();
        let entry = one_queued(&n);
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = replay_outbox(&n.dir, NOW + 2);
        assert!(matches!(r, Err(WorkError::Io(_))), "{mode:o}: {r:?}");
        assert!(
            records(&n).starts_with("OK records=1 "),
            "{mode:o}: {}",
            records(&n)
        );
        assert!(entry.exists(), "{mode:o}: the entry was moved");
    }
}

/// Every value a request field could hold that would name a place on disk if it were ever joined to a path.
#[cfg(unix)]
fn hostile(victim: &Path) -> Vec<String> {
    vec![
        "../escape".into(),
        "../../escape".into(),
        victim.join("abs").to_string_lossy().into_owned(),
        "lnk/inside".into(),
        "a\u{0}b".into(),
        "work/../../escape".into(),
    ]
}

/// Each request with one string field (or one numeric field) replaced by `v`, per field of the request.
fn with_each_field(request: &str, v: &str) -> Vec<(String, String)> {
    let base: serde_json::Value = serde_json::from_str(request).unwrap();
    base.as_object()
        .unwrap()
        .keys()
        .map(|k| {
            let mut m = base.clone();
            m[k] = serde_json::Value::String(v.to_string());
            (k.clone(), m.to_string())
        })
        .collect()
}

// Unix only: makes a node key and a symbolic link
#[cfg(unix)]
#[test]
fn t35_no_request_field_of_any_kind_becomes_a_path() {
    const DECISION: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"How many claims?","output":"SELECT 1","run_id":"run-s1-a","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":120,"output_tokens":40,"cost_micro_usd":90}"#;
    let victim = tempfile::tempdir().unwrap();
    let n = node();
    let root = n.dir.parent().unwrap().to_path_buf();
    std::os::unix::fs::symlink(victim.path(), n.dir.join("lnk")).unwrap();
    // the places a record may write in, by design
    let allowed = ["ledger", "work", "outbox", "approvals"].map(|d| n.dir.join(d));
    let mut outcomes = Vec::new();
    let mut ts = NOW;
    for v in hostile(victim.path()) {
        let mut cases: Vec<(&str, String, String)> = with_each_field(DECISION, &v)
            .into_iter()
            .map(|(k, r)| ("decision", k, r))
            .collect();
        for t in A_TYPES.iter().chain(B_TYPES.iter()) {
            for (k, r) in with_each_field(&req(t), &v) {
                cases.push((t, k, r));
            }
        }
        for (kind, field, request) in cases {
            let before: std::collections::BTreeSet<PathBuf> = walk(&root).into_iter().collect();
            ts += 1;
            let ok = if kind == "decision" {
                entropa_gate::node::record(&n.dir, &request).is_ok()
            } else if A_TYPES.contains(&kind) {
                record_work(&n.dir, &alice(&n), &request, ts).is_ok()
            } else {
                record_work(&n.dir, &bob(&n), &request, ts).is_ok()
            };
            let after: std::collections::BTreeSet<PathBuf> = walk(&root).into_iter().collect();
            for p in after.difference(&before) {
                assert!(
                    allowed.iter().any(|a| p.starts_with(a)),
                    "{kind}.{field}={v:?} made {p:?}"
                );
            }
            assert_eq!(
                std::fs::read_dir(victim.path()).unwrap().count(),
                0,
                "{kind}.{field}={v:?} wrote outside the node"
            );
            outcomes.push((kind, field, v.clone(), ok));
        }
    }
    // every work field and every closed-vocabulary decision field refuses such a value; the decision's free-text fields
    // (the input and output it hashes, and the run and model names it keeps as text) record it as data, never as a path
    let recorded: Vec<_> = outcomes.iter().filter(|o| o.3).collect();
    for o in &recorded {
        assert!(
            o.0 == "decision" && ["input", "output", "run_id", "model_id"].contains(&o.1.as_str()),
            "accepted: {o:?}"
        );
    }
    // 6 values, each in every field: 11 decision fields and 38 work fields over the nine kinds
    assert_eq!(outcomes.len(), 6 * 49);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t36_a_duplicate_is_found_by_content_whatever_its_spelling_and_a_replayed_copy_is_not_appended_twice(
) {
    let n = node();
    let b = bob(&n);
    let e = format!(
        r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":3,"total":11,"ts":{NOW}}}"#
    );
    record_work(&n.dir, &b, &e, NOW).unwrap();
    // the same event spelled differently: other key order, white space, escaped characters
    let respelled = [
        format!(
            r#"{{"total":11,"failing":3,"branch_sha256":"{H1}","commit":"{C1}","event":"red_commit","ts":{NOW}}}"#
        ),
        format!(
            "{{ \"event\" : \"red_commit\" ,\n \"commit\":\"{C1}\", \"branch_sha256\":\"{H1}\",\"failing\":3,\"total\":11,\"ts\":{NOW} }}"
        ),
        format!(
            r#"{{"event":"red_commit","commit":"{C1}","branch_sha256":"{H1}","failing":3,"total":11,"ts":{NOW}}}"#
        ),
    ];
    for r in &respelled {
        assert_eq!(
            refused(record_work(&n.dir, &b, r, NOW + 1)),
            "duplicate_event",
            "{r}"
        );
    }
    assert!(records(&n).starts_with("OK records=1 "));
    // an event queued, appended by a replay, then its kept copy put back into the outbox: not appended a second time
    let n = node();
    let entry = one_queued(&n);
    assert_eq!(replay_outbox(&n.dir, NOW + 2), Ok(1));
    let kept = n.dir.join("outbox/done").join(entry.file_name().unwrap());
    std::fs::copy(&kept, &entry).unwrap();
    let _ = replay_outbox(&n.dir, NOW + 3);
    assert!(records(&n).starts_with("OK records=2 "), "{}", records(&n));
}

// Unix only: makes a node key, symbolic links and changes permission bits
#[cfg(unix)]
#[test]
fn t37_a_trust_revocation_or_directory_file_others_can_write_or_a_link_is_not_trusted() {
    use std::os::unix::fs::PermissionsExt;
    for f in ["work-trust.json", "work-revocations.bin"] {
        for how in ["group-writable", "other-writable", "link"] {
            let n = node();
            let p = n.dir.join(f);
            let t = tempfile::tempdir().unwrap();
            match how {
                "group-writable" => {
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap()
                }
                "other-writable" => {
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o602)).unwrap()
                }
                _ => {
                    let elsewhere = t.path().join(f);
                    std::fs::rename(&p, &elsewhere).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
                }
            }
            let r = record_work(&n.dir, &bob(&n), &req("red_commit"), NOW);
            assert!(r.is_err(), "{f} {how}: recorded");
            assert!(
                verify_work(&n.dir).map_or(true, |s| s.starts_with("OK records=0 ")),
                "{f} {how}"
            );
        }
    }
    for how in ["group-writable", "other-writable", "link"] {
        let n = node();
        let a = appr_dir(&n, None, true);
        let p = n.dir.join("approvals-directory.json");
        let t = tempfile::tempdir().unwrap();
        match how {
            "group-writable" => {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap()
            }
            "other-writable" => {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o602)).unwrap()
            }
            _ => {
                let elsewhere = t.path().join("approvals-directory.json");
                std::fs::rename(&p, &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
            }
        }
        let e = ApprovalEvent::request_v3(
            &node_id_of(&n),
            &a.bob_id,
            NOW,
            ActionClass::Publish,
            H1,
            "work",
            3600,
        );
        assert!(
            record_approval(&n.dir, &signed(&a.bob, &e), NOW).is_err(),
            "approvals-directory.json {how}: recorded"
        );
    }
}

// Unix only: makes a node key, a symbolic link and changes permission bits
#[cfg(unix)]
#[test]
fn t38_a_revocation_list_others_can_write_or_a_link_is_refused_as_missing_and_nothing_is_recorded()
{
    use std::os::unix::fs::PermissionsExt;
    for how in ["group-writable", "other-writable", "link"] {
        let n = node();
        let p = n.dir.join("work-revocations.bin");
        let t = tempfile::tempdir().unwrap();
        match how {
            "group-writable" => {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap()
            }
            "other-writable" => {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o602)).unwrap()
            }
            _ => {
                let elsewhere = t.path().join("work-revocations.bin");
                std::fs::rename(&p, &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
            }
        }
        assert_eq!(
            refused(record_work(&n.dir, &bob(&n), &req("red_commit"), NOW)),
            "revocation_missing",
            "{how}"
        );
        assert!(
            records(&n).starts_with("OK records=0 "),
            "{how}: {}",
            records(&n)
        );
    }
}

// Unix only: makes a node key and changes permission bits
#[cfg(unix)]
#[test]
fn t39_a_node_directory_others_can_write_is_refused_at_record_replay_and_approve() {
    use std::os::unix::fs::PermissionsExt;
    for mode in [0o770, 0o707, 0o777] {
        // record
        let n = node();
        std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = record_work(&n.dir, &bob(&n), &req("red_commit"), NOW);
        std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        match r {
            Err(WorkError::Io(m)) => assert!(
                m.contains("chmod"),
                "{mode:o}: the message names the fix: {m}"
            ),
            other => panic!("{mode:o}: record: {other:?}"),
        }
        assert!(
            records(&n).starts_with("OK records=0 "),
            "{mode:o}: {}",
            records(&n)
        );
        // replay: one event waits in the outbox
        let n = node();
        let entry = one_queued(&n);
        std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = replay_outbox(&n.dir, NOW + 2);
        std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(r, Err(WorkError::Io(_))),
            "{mode:o}: replay: {r:?}"
        );
        assert!(entry.exists(), "{mode:o}: the entry was moved");
        assert!(
            records(&n).starts_with("OK records=1 "),
            "{mode:o}: {}",
            records(&n)
        );
        // approve
        let n = node();
        let a = appr_dir(&n, None, true);
        let e = ApprovalEvent::request_v3(
            &node_id_of(&n),
            &a.bob_id,
            NOW,
            ActionClass::Publish,
            H1,
            "work",
            3600,
        );
        std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = record_approval(&n.dir, &signed(&a.bob, &e), NOW);
        std::fs::set_permissions(&n.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(r, Err(WorkError::Io(_))),
            "{mode:o}: approve: {r:?}"
        );
        assert!(
            read_approvals(&n.dir).unwrap().is_empty(),
            "{mode:o}: an approval was recorded"
        );
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an_outbox_entry_with_a_known_field_of_the_wrong_kind_goes_to_stuck_and_never_loses_the_field() {
    let mut wrong = Vec::new();
    for (k, v) in [
        ("commit", "5"),
        ("commit", "false"),
        ("sha256", "[\"x\"]"),
        ("id", "{}"),
        ("other_commit", "7"),
        ("other_sha256", "0"),
        ("pr", "\"18\""),
        ("pr", "-1"),
        ("pr", "1.0"),
        // a field no event has would be lost the same way
        ("note", "\"x\""),
        ("note", "null"),
    ] {
        let n = node();
        let out = n.dir.join("outbox");
        std::fs::create_dir(&out).unwrap();
        // Unix only: the outbox must be the owner's alone
        std::fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        // what the field replaces, where this event has it already
        let id = if k == "id" { v } else { "\"f-1\"" };
        let extra = if k == "id" {
            String::new()
        } else {
            format!(r#","{k}":{v}"#)
        };
        let entry = format!(
            r#"{{"handle":"builder-agent","ts":{NOW},"work":{{"event":"finding","subject":"bob","token_id":"{:032x}","id":{id},"severity":"low","counts":[]{extra}}}}}"#,
            2
        );
        std::fs::write(out.join("00000001.json"), &entry).unwrap();
        let taken = replay_outbox(&n.dir, NOW);
        let stuck = out.join("stuck/00000001.json").exists();
        if !matches!(taken, Ok(0)) || !stuck {
            wrong.push(format!("{k}: {v} -> {taken:?}, stuck {stuck}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Each way a ledger's folder can be there without being readable as one (see `damage`).
#[cfg(unix)]
const DAMAGES: [&str; 4] = [
    "a link to nothing",
    "a plain file",
    "its files are links to nothing",
    "a folder that cannot be entered",
];
/// Damage the good ledger at `at` in that way.
#[cfg(unix)]
fn damage(what: &str, at: &Path) {
    use std::os::unix::fs::{symlink, PermissionsExt};
    match what {
        "a link to nothing" => {
            std::fs::rename(at, at.with_extension("away")).unwrap();
            symlink("nowhere", at).unwrap();
        }
        "a plain file" => {
            std::fs::rename(at, at.with_extension("away")).unwrap();
            std::fs::write(at, "").unwrap();
        }
        "its files are links to nothing" => {
            for f in ["records.log", "checkpoints.log"] {
                std::fs::remove_file(at.join(f)).unwrap();
                symlink("nowhere", at.join(f)).unwrap();
            }
        }
        _ => std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o000)).unwrap(),
    }
}
#[cfg(unix)]
const DECISION: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r1","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t48_a_ledger_that_is_there_but_does_not_open_is_never_read_as_an_empty_one() {
    use std::os::unix::fs::PermissionsExt;
    let mut wrong = Vec::new();
    for what in DAMAGES {
        let n = node();
        let a = appr_dir(&n, None, true);
        entropa_gate::node::record(&n.dir, DECISION).unwrap();
        record_work(&n.dir, &bob(&n), &req("red_commit"), NOW).unwrap();
        ask(&n, &a, ActionClass::Publish, NOW);
        for sub in ["ledger", "work", "approvals"] {
            damage(what, &n.dir.join(sub));
        }
        let mut must_fail = |who: &str, got: Result<String, String>| {
            if let Ok(v) = got {
                wrong.push(format!("{what}, {who}: {v}"));
            }
        };
        let d = &n.dir;
        let text = |e: entropa_gate::GateError| e.to_string();
        must_fail("verify", entropa_gate::node::verify(d).map_err(text));
        must_fail(
            "status",
            entropa_gate::node::status(d)
                .map(|s| format!("{} records", s.records))
                .map_err(text),
        );
        must_fail("work verify", verify_work(d).map_err(text));
        must_fail(
            "work read",
            read_work(d)
                .map(|r| format!("{} events", r.len()))
                .map_err(text),
        );
        must_fail(
            "approvals read",
            read_approvals(d)
                .map(|r| format!("{} events", r.len()))
                .map_err(text),
        );
        must_fail(
            "approvals state",
            approvals_state(d, NOW + 1)
                .map(|_| "a state".into())
                .map_err(text),
        );
        let out = n._t.path().join("out");
        must_fail(
            "work export",
            export_work(d, &out)
                .map(|()| "exported".into())
                .map_err(text),
        );
        if out.exists() {
            wrong.push(format!("{what}, work export: something was written"));
        }
        // the folders can be removed again
        for sub in ["ledger", "work", "approvals"] {
            let _ = std::fs::set_permissions(d.join(sub), std::fs::Permissions::from_mode(0o700));
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t49_no_approval_is_recorded_beside_an_approvals_ledger_that_does_not_open() {
    use std::os::unix::fs::PermissionsExt;
    for what in DAMAGES {
        let n = node();
        let a = appr_dir(&n, None, true);
        ask(&n, &a, ActionClass::Publish, NOW);
        let at = n.dir.join("approvals");
        damage(what, &at);
        let e = ApprovalEvent::request_v3(
            &node_id_of(&n),
            &a.bob_id,
            NOW + 1,
            ActionClass::Publish,
            H2,
            "work",
            3600,
        );
        let r = record_approval(&n.dir, &signed(&a.bob, &e), NOW + 1);
        assert!(matches!(r, Err(WorkError::Io(_))), "{what}: {r:?}");
        assert!(!n.dir.join("nowhere").exists(), "{what}: a new ledger");
        if at.is_dir() {
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t50_no_ledger_yet_reads_as_empty_and_a_link_to_a_ledger_folder_as_that_ledger() {
    let n = node();
    assert_eq!(
        entropa_gate::node::verify(&n.dir).unwrap(),
        "OK records=0 checkpoints=0"
    );
    assert_eq!(entropa_gate::node::status(&n.dir).unwrap().records, 0);
    assert_eq!(records(&n), "OK records=0 checkpoints=0 root=");
    assert_eq!(read_work(&n.dir).unwrap().len(), 0);
    assert_eq!(read_approvals(&n.dir).unwrap().len(), 0);
    let out = n._t.path().join("out");
    export_work(&n.dir, &out).unwrap();
    assert!(!out.join("work").exists() && !out.join("approvals").exists());
    // the folder may be a link to a folder elsewhere
    record_work(&n.dir, &bob(&n), &req("red_commit"), NOW).unwrap();
    let whole = records(&n);
    let elsewhere = n._t.path().join("elsewhere");
    std::fs::rename(n.dir.join("work"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, n.dir.join("work")).unwrap();
    assert_eq!(records(&n), whole);
    let out = n._t.path().join("out2");
    export_work(&n.dir, &out).unwrap();
    assert_eq!(verify_work(&out).unwrap(), whole);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t51_a_work_export_refuses_a_pipe_or_a_folder_where_a_file_goes_before_it_writes_anything() {
    let mut wrong = Vec::new();
    let public = ["node.pub", "work-trust.json", "approvals-directory.json"];
    let of_a_ledger = ["records.log", "checkpoints.log", "witnesses.log"];
    let mut sources: Vec<(&str, &str)> = public.iter().map(|f| ("", *f)).collect();
    for sub in ["work", "approvals"] {
        sources.extend(of_a_ledger.iter().map(|f| (sub, *f)));
    }
    for (sub, name) in sources {
        for what in ["a pipe", "a folder"] {
            let n = node();
            let a = appr_dir(&n, None, true);
            record_work(&n.dir, &bob(&n), &req("red_commit"), NOW).unwrap();
            ask(&n, &a, ActionClass::Publish, NOW);
            let at = n.dir.join(sub).join(name);
            if at.exists() {
                std::fs::remove_file(&at).unwrap();
            }
            if what == "a pipe" {
                let made = std::process::Command::new("mkfifo").arg(&at).status();
                assert!(made.unwrap().success());
            } else {
                std::fs::create_dir(&at).unwrap();
            }
            let (dir, out) = (n.dir.clone(), n._t.path().join("out"));
            let to = out.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            // a thread that waits on the pipe for ever ends with the test process
            std::thread::spawn(move || tx.send(export_work(&dir, &to).map_err(|e| e.to_string())));
            let case = format!("{what} at {sub}/{name}");
            match rx.recv_timeout(std::time::Duration::from_secs(5)) {
                Err(_) => wrong.push(format!("{case}: still waiting after 5 s")),
                Ok(Ok(())) => wrong.push(format!("{case}: exported")),
                Ok(Err(e)) if !e.contains(name) || !e.contains(sub) => {
                    wrong.push(format!("{case}: not named: {e}"));
                }
                Ok(Err(_)) => {}
            }
            if out.exists() {
                wrong.push(format!("{case}: something was written"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t54_a_work_export_refuses_a_ledger_of_which_only_one_file_is_there_and_names_the_other() {
    let mut wrong = Vec::new();
    for sub in ["work", "approvals"] {
        for (gone, also_said) in [("records.log", ""), ("checkpoints.log", "the next record")] {
            let n = node();
            let a = appr_dir(&n, None, true);
            record_work(&n.dir, &bob(&n), &req("red_commit"), NOW).unwrap();
            ask(&n, &a, ActionClass::Publish, NOW);
            std::fs::remove_file(n.dir.join(sub).join(gone)).unwrap();
            let out = n._t.path().join("out");
            match export_work(&n.dir, &out).map_err(|e| e.to_string()) {
                Ok(()) => wrong.push(format!("{sub} without {gone}: exported")),
                Err(e) if !(e.contains(sub) && e.contains(gone) && e.contains(also_said)) => {
                    wrong.push(format!("{sub} without {gone}: not said: {e}"));
                }
                Err(_) => {}
            }
            if out.exists() {
                wrong.push(format!("{sub} without {gone}: something was written"));
            }
            // a stop between the first record and its checkpoint leaves the same files, and the next record repairs them
            if gone == "checkpoints.log" {
                if sub == "work" {
                    record_work(&n.dir, &bob(&n), &req("red_commit"), NOW + 1).unwrap();
                } else {
                    ask(&n, &a, ActionClass::Publish, NOW + 1);
                }
                if let Err(e) = export_work(&n.dir, &out) {
                    wrong.push(format!("{sub} after the next record: {e}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t55_a_ledger_folder_with_no_files_or_only_an_empty_record_file_is_exported_as_a_new_one() {
    for with_file in [false, true] {
        let n = node();
        for sub in ["work", "approvals"] {
            std::fs::create_dir(n.dir.join(sub)).unwrap();
            if with_file {
                std::fs::write(n.dir.join(sub).join("records.log"), "").unwrap();
            }
        }
        let out = n._t.path().join("out");
        export_work(&n.dir, &out).unwrap();
        assert_eq!(
            verify_work(&out).unwrap(),
            "OK records=0 checkpoints=0 root="
        );
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t52_an_outbox_entry_with_a_key_given_twice_is_set_aside_and_never_recorded() {
    let mut wrong = Vec::new();
    let id = format!("{:032x}", 2);
    let work = |more: &str| {
        format!(
            r#""work":{{"event":"finding","subject":"bob","token_id":"{id}","id":"f-1","severity":"low","counts":[]{more}}}"#
        )
    };
    let entry = |head: &str, work: &str| format!(r#"{{"handle":"builder-agent",{head},{work}}}"#);
    let ts = format!(r#""ts":{NOW}"#);
    let cases = [
        ("control", entry(&ts, &work("")), Ok(1)),
        ("id", entry(&ts, &work(r#","id":"f-2""#)), Ok(0)),
        (
            "severity",
            entry(&ts, &work(r#","severity":"high""#)),
            Ok(0),
        ),
        ("ts", entry(&format!("{ts},{ts}"), &work("")), Ok(0)),
        (
            "work",
            entry(&ts, &format!("{},{}", work(""), work(""))),
            Ok(0),
        ),
    ];
    for (what, text, want) in cases {
        let n = node();
        let out = n.dir.join("outbox");
        std::fs::create_dir(&out).unwrap();
        // Unix only: the outbox must be the owner's alone
        std::fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::fs::create_dir(out.join("done")).unwrap();
        std::fs::set_permissions(
            out.join("done"),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        std::fs::write(out.join("00000001.json"), &text).unwrap();
        let taken = replay_outbox(&n.dir, NOW);
        let kept = std::fs::read_to_string(out.join("stuck/00000001.json")).ok();
        let set_aside = kept.as_deref() == Some(text.as_str());
        if taken != want || set_aside != (want == Ok(0)) {
            wrong.push(format!("{what}: {taken:?}, set aside {set_aside}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t55_an_outbox_entry_with_a_field_the_node_never_writes_is_set_aside_and_never_recorded() {
    let mut wrong = Vec::new();
    let id = format!("{:032x}", 2);
    let work = |more: &str| {
        format!(
            r#""work":{{"event":"finding","subject":"bob","token_id":"{id}","id":"f-1","severity":"low","counts":[]{more}}}"#
        )
    };
    let entry = |head: &str, work: &str| format!(r#"{{"handle":"builder-agent",{head},{work}}}"#);
    let ts = format!(r#""ts":{NOW}"#);
    let cases = [
        ("control", entry(&ts, &work("")), Ok(1)),
        (
            "beside the three fields",
            entry(&format!(r#"{ts},"note":"x""#), &work("")),
            Ok(0),
        ),
        (
            "with no value",
            entry(&format!(r#"{ts},"note":null"#), &work("")),
            Ok(0),
        ),
        ("in the work", entry(&ts, &work(r#","note":"x""#)), Ok(0)),
    ];
    for (what, text, want) in cases {
        let n = node();
        let out = n.dir.join("outbox");
        std::fs::create_dir(&out).unwrap();
        // Unix only: the outbox must be the owner's alone
        std::fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::fs::create_dir(out.join("done")).unwrap();
        std::fs::set_permissions(
            out.join("done"),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        std::fs::write(out.join("00000001.json"), &text).unwrap();
        let taken = replay_outbox(&n.dir, NOW);
        let kept = std::fs::read_to_string(out.join("stuck/00000001.json")).ok();
        let set_aside = kept.as_deref() == Some(text.as_str());
        if taken != want || set_aside != (want == Ok(0)) {
            wrong.push(format!("{what}: {taken:?}, set aside {set_aside}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn t53_a_pipe_in_place_of_the_node_public_key_is_an_error_and_never_waited_for() {
    let n = node();
    let a = appr_dir(&n, None, true);
    record_work(&n.dir, &bob(&n), &req("red_commit"), NOW).unwrap();
    ask(&n, &a, ActionClass::Publish, NOW);
    let at = n.dir.join("node.pub");
    std::fs::remove_file(&at).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&at).status();
    assert!(made.unwrap().success());
    type Call = (&'static str, fn(&Path) -> bool);
    let calls: [Call; 3] = [
        ("work verify", |d| verify_work(d).is_err()),
        ("work read", |d| read_work(d).is_err()),
        ("approvals read", |d| read_approvals(d).is_err()),
    ];
    let mut wrong = Vec::new();
    for (what, refused) in calls {
        let (dir, (tx, rx)) = (n.dir.clone(), std::sync::mpsc::channel());
        // a thread that waits on the pipe for ever ends with the test process
        std::thread::spawn(move || tx.send(refused(&dir)));
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(true) => {}
            Ok(false) => wrong.push(format!("{what}: accepted")),
            Err(_) => wrong.push(format!("{what}: still waiting after 5 s")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
