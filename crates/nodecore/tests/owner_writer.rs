//! The one writer of version 2 records: it asks the rules over the whole ledger before it signs, and a refused record changes nothing.
//! Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
use entropa_core::Probe;
use entropa_ledger::header::RECORDS_2_HEADER;
use entropa_ledger::*;
use entropa_nodecore::{
    append, append_record_v2, append_v2, decision_fields, decision_v2, owner_rules, verify_ledger,
    LedgerV2,
};
use std::path::{Path, PathBuf};

const REQUEST: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

fn key() -> Probe {
    Probe::from_signing_key_hex(&"2e".repeat(32)).unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("owner-writer-{tag}-{of_this_run}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn decisions(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
fn works(k: Kind) -> bool {
    k == Kind::WorkEvent
}
fn owner(ledger: LedgerKind, tenant: Option<&str>, synthetic: bool) -> OwnerNames {
    OwnerNames {
        ledger,
        tenant: tenant.map(String::from),
        handle: None,
        synthetic,
        tenant_text: None,
        handle_text: None,
    }
}
fn acme() -> BodyV2 {
    BodyV2::Names(owner(LedgerKind::Decisions, Some("acme"), false))
}
fn a_word(list: WordList, word: &str, text: Option<&str>) -> BodyV2 {
    BodyV2::Word(OwnerWord {
        list,
        word: word.into(),
        text: text.map(String::from),
    })
}
/// A decision under the names of [`acme`], with one thing changed.
fn a_decision(change: impl FnOnce(&mut DecisionV2)) -> BodyV2 {
    let mut d = DecisionV2 {
        whose: Whose {
            tenant: Some("acme".into()),
            handle: None,
            synthetic: false,
        },
        subject_hash: "ab".repeat(32),
        label: "chat".into(),
        decision: Decision::Allow,
        reason: "none".into(),
        agent: ModelV2 {
            provider: "openai".into(),
            model_id: "m".into(),
            input_tokens: 1,
            output_tokens: 1,
            cost_micro_usd: 1,
        },
    };
    change(&mut d);
    BodyV2::Decision(d)
}
/// Every name in the ledger folder with its bytes, and `None` for a folder.
fn all(d: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let mut v: Vec<_> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&p).ok())
        })
        .collect();
    v.sort();
    v
}
fn to_switch(d: &Path) -> LedgerV2 {
    LedgerV2::open_to_switch(d, decisions, &key().pubkey_hex()).unwrap()
}
fn open(d: &Path) -> LedgerV2 {
    LedgerV2::open(d, decisions, &key().pubkey_hex()).unwrap()
}
fn verified(d: &Path) -> String {
    let (top, l) = (d.parent().unwrap(), d.file_name().unwrap());
    verify_ledger(top, l.to_str().unwrap(), decisions, &key().pubkey_hex()).unwrap()
}

#[test]
fn w1_the_names_close_the_ledger_to_version_1_and_what_follows_verifies() {
    let (k, top) = (key(), dir("w1"));
    let d = top.join("l");
    let old = decision_fields(REQUEST, &k.pubkey_hex()).unwrap();
    append_v2(&top, "l", &k, &old).unwrap();
    append_v2(&top, "l", &k, &old).unwrap();
    let mut l = to_switch(&d);
    assert!(l.names().is_none());
    assert!(
        d.join(".lock").is_file(),
        "opened only: nothing is switched"
    );
    assert!(!d.join("ledger.id").exists());
    let r = l.append(&k, v2::TS, acme()).unwrap();
    assert_eq!((r.index, r.size), (2, 3));
    assert_eq!(l.names().unwrap().tenant.as_deref(), Some("acme"));
    let r = l.append(&k, v2::TS, a_decision(|_| ())).unwrap();
    assert_eq!((r.index, r.size), (3, 4));
    drop(l);
    assert_eq!(
        std::fs::read_to_string(d.join("ledger.id")).unwrap(),
        RECORDS_2_HEADER
    );
    let names: Vec<String> = all(&d).into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        [".lock", "checkpoints.log", "ledger.id", "records.log"]
    );
    assert!(d.join(".lock").is_dir());
    assert_eq!(verified(&d), "OK records=4 checkpoints=4");
    // the warm writer of version 1 this process keeps does not get in again
    let before = all(&d);
    let e = append_v2(&top, "l", &k, &old).unwrap_err().to_string();
    assert!(e.contains("version 1 records only"), "{e}");
    assert_eq!(all(&d), before);
    // a later opening goes on under the names it finds
    let mut l = open(&d);
    assert_eq!(l.rules().seen(), 4);
    let whose = Whose {
        tenant: Some("acme".into()),
        handle: None,
        synthetic: false,
    };
    let (body, ts) = decision_v2(REQUEST, &whose).unwrap();
    let r = l.append(&k, ts, body).unwrap();
    assert_eq!(r.index, 4);
    drop(l);
    assert_eq!(verified(&d), "OK records=5 checkpoints=5");
    // the same question and answer have the same subject hash in both versions
    let store = FileStore::open_read_only(&d).unwrap();
    let text = |i| String::from_utf8_lossy(&store.record(i).unwrap()).into_owned();
    assert!(text(0).contains(&old.subject_hash) && text(4).contains(&old.subject_hash));
    assert_eq!(owner_rules(&store, decisions).unwrap().seen(), 5);
}

#[test]
fn w2_a_refused_record_changes_nothing() {
    let (k, d) = (key(), dir("w2").join("l"));
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    let refused = |l: &mut LedgerV2, ts: u64, body: BodyV2, why: &str| {
        let before = all(&d);
        let e = l.append(&k, ts, body.clone()).unwrap_err().to_string();
        assert!(e.contains(why), "{body:?}: {e}");
        assert_eq!(all(&d), before, "{body:?}");
    };
    // before the switch: nothing but the names, and only names this ledger can take
    let mut l = to_switch(&d);
    let label = |w, t| a_word(WordList::Label, w, t);
    let named = |ledger, tenant| BodyV2::Names(owner(ledger, tenant, false));
    refused(&mut l, v2::TS, a_decision(|_| ()), "names");
    refused(&mut l, v2::TS, label("x-a", None), "names");
    let other = named(LedgerKind::Work, None);
    refused(&mut l, v2::TS, other.clone(), "another ledger");
    refused(
        &mut l,
        v2::TS,
        named(LedgerKind::Decisions, Some("x-a")),
        "tenant",
    );
    refused(
        &mut l,
        v2::TS,
        named(LedgerKind::Decisions, Some("verified")),
        "tenant",
    );
    refused(&mut l, 1 << 53, acme(), "ts");
    l.append(&k, v2::TS, acme()).unwrap();
    // after it
    let undefined = "that no record before it defines";
    for (body, why) in [
        (a_decision(|d| d.label = "x-a".into()), undefined),
        (a_decision(|d| d.reason = "x-a".into()), undefined),
        (a_decision(|d| d.agent.provider = "x-a".into()), undefined),
        (a_decision(|d| d.label = "gdpr_request".into()), "label"),
        (a_decision(|d| d.agent.model_id = "a b".into()), "model_id"),
        (a_decision(|d| d.whose.tenant = None), "not those in force"),
        (
            a_decision(|d| d.whose.handle = Some("n".into())),
            "not those in force",
        ),
        (
            a_decision(|d| d.whose.synthetic = true),
            "not those in force",
        ),
        (other, "another ledger"),
        (a_word(WordList::Actor, "x-a", None), "does not have"),
        (label("a", None), "word"),
        (label("x-a", Some("mail me@example.org")), "text"),
        (label("x-a", Some("")), "text"),
    ] {
        refused(&mut l, v2::TS, body, why);
    }
    let work = WorkV2 {
        whose: Whose {
            tenant: Some("acme".into()),
            handle: None,
            synthetic: false,
        },
        actor: "builder-agent".into(),
        work: v2::meta(1),
    };
    refused(
        &mut l,
        v2::TS,
        BodyV2::Work(work),
        "not a record of this ledger",
    );
    // another key
    let before = all(&d);
    assert!(l
        .append(&Probe::spawn(), v2::TS, a_decision(|_| ()))
        .is_err());
    assert_eq!(all(&d), before);
    drop(l);
    assert_eq!(verified(&d), "OK records=2 checkpoints=2");
}

#[test]
fn w3_the_last_word_that_fits_is_taken_and_the_next_refused() {
    let (k, d) = (key(), dir("w3").join("l"));
    let mut l = to_switch(&d);
    l.append(&k, v2::TS, acme()).unwrap();
    let mut full = |make: &dyn Fn(usize) -> BodyV2, fits: usize, why: &str| {
        for i in 0..fits {
            l.append(&k, v2::TS, make(i)).unwrap();
        }
        let before = all(&d);
        let e = l.append(&k, v2::TS, make(fits)).unwrap_err().to_string();
        assert!(e.contains(why), "{e}");
        assert_eq!(all(&d), before);
    };
    let label = |i: usize| a_word(WordList::Label, &format!("x-w{i}"), None);
    full(&label, 64, "too many owner's words");
    // the first definition stands: three more
    let again = |i: usize| a_word(WordList::Label, "x-w0", Some(&format!("Text {i}")));
    full(&again, 3, "defined too often");
    let names = |i: usize| BodyV2::Names(owner(LedgerKind::Decisions, None, i == 1));
    full(&names, 7, "set too often");
    drop(l);
    assert_eq!(verified(&d), "OK records=75 checkpoints=75");
}

#[test]
fn w4_a_ledger_with_a_log_id_is_not_switched() {
    use entropa_core::anchor::sign_v3;
    let k = key();
    let log = [7u8; 32];
    let id = format!(
        r#"{{"log_id":"{}","role":"evidence","format":3}}"#,
        hex::encode(log)
    );
    for with_checkpoint in [false, true] {
        let d = dir("w4").join("l");
        v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
        std::fs::write(d.join("ledger.id"), &id).unwrap();
        if with_checkpoint {
            let root = FileStore::open_read_only(&d).unwrap().checkpoints()[0].root;
            let cp = sign_v3(&k, &log, "evidence", 1, &[0; 32], &root, 1, v2::TS).unwrap();
            let mut lines = std::fs::read_to_string(d.join("checkpoints.log")).unwrap();
            lines.push_str(&format!("{}\n", serde_json::to_string(&cp).unwrap()));
            std::fs::write(d.join("checkpoints.log"), lines).unwrap();
            let read = FileStore::open_read_only(&d).unwrap();
            assert_eq!(read.any_checkpoints().len(), 2, "control");
        }
        let before = all(&d);
        let e = LedgerV2::open_to_switch(&d, decisions, &k.pubkey_hex()).unwrap_err();
        let e = format!("{e:?}");
        assert!(e.contains("names its log"), "{e}");
        assert_eq!(all(&d), before);
    }
}

#[test]
fn w5_a_switch_stopped_anywhere_is_finished_by_the_same_step() {
    let k = key();
    let header = |d: &Path| std::fs::write(d.join("ledger.id"), RECORDS_2_HEADER).unwrap();
    let folder = |d: &Path, name: &str| std::fs::create_dir(d.join(name)).unwrap();
    let swapped = |d: &Path| {
        std::fs::rename(d.join(".lock"), d.join(".lock.swap")).unwrap();
        folder(d, ".lock");
    };
    let names = v2::record(&k, &v2::names(&k, "decisions", Some("acme"), false));
    let uncovered = |d: &Path| {
        let mut log = std::fs::read(d.join("records.log")).unwrap();
        log.extend(format!("{}\n", hex::encode(&names)).bytes());
        std::fs::write(d.join("records.log"), log).unwrap();
    };
    type Stop<'a> = &'a dyn Fn(&Path);
    let stops: [(&str, Stop, bool); 7] = [
        ("header", &header, true),
        (
            "header, new folder beside",
            &|d| {
                header(d);
                folder(d, ".lock.swap");
            },
            true,
        ),
        (
            "swapped, old file left",
            &|d| {
                header(d);
                swapped(d);
            },
            true,
        ),
        (
            "swapped",
            &|d| {
                header(d);
                std::fs::remove_file(d.join(".lock")).unwrap();
                folder(d, ".lock");
            },
            true,
        ),
        (
            "between two renames: no lock",
            &|d| {
                header(d);
                std::fs::remove_file(d.join(".lock")).unwrap();
            },
            true,
        ),
        (
            "names, no checkpoint",
            &|d| {
                header(d);
                swapped(d);
                uncovered(d);
            },
            false,
        ),
        (
            "half of the names",
            &|d| {
                header(d);
                swapped(d);
                uncovered(d);
                let log = std::fs::read(d.join("records.log")).unwrap();
                std::fs::write(d.join("records.log"), &log[..log.len() - 40]).unwrap();
            },
            false,
        ),
    ];
    for (what, stop, verifies) in stops {
        let top = dir("w5");
        let d = top.join("l");
        v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
        stop(&d);
        let line = verify_ledger(&top, "l", decisions, &k.pubkey_hex());
        assert_eq!(line.is_ok(), verifies, "{what}: {line:?}");
        // nobody else goes on with it: a decision waits for the names, and a version 1 record is refused
        let old = decision_fields(REQUEST, &k.pubkey_hex()).unwrap();
        assert!(append_v2(&top, "l", &k, &old).is_err(), "{what}");
        let mut l = open(&d);
        let e = l.append(&k, v2::TS, a_decision(|_| ())).unwrap_err();
        assert!(e.to_string().contains("no version 2 record"), "{what}: {e}");
        drop(l);
        let mut l = to_switch(&d);
        let r = l.append(&k, v2::TS, acme()).unwrap();
        assert_eq!((r.index, r.size), (1, 2), "{what}");
        drop(l);
        assert!(d.join(".lock").is_dir(), "{what}");
        assert!(!d.join(".lock.swap").exists(), "{what}");
        assert_eq!(verified(&d), "OK records=2 checkpoints=2", "{what}");
    }
}

#[test]
fn w6_one_writer_at_a_time_and_none_is_lost() {
    let (k, d) = (key(), dir("w6").join("l"));
    let mut l = to_switch(&d);
    let busy = |r: Result<LedgerV2, LedgerError>| match r {
        Err(LedgerError::Io(m)) => m.contains("open elsewhere"),
        _ => false,
    };
    let pubkey = k.pubkey_hex();
    assert!(busy(LedgerV2::open_to_switch(&d, decisions, &pubkey)));
    l.append(&k, v2::TS, acme()).unwrap();
    assert!(busy(LedgerV2::open_to_switch(&d, decisions, &pubkey)));
    assert!(busy(LedgerV2::open(&d, decisions, &pubkey)));
    drop(l);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..5 {
                    let mut l = loop {
                        match LedgerV2::open(&d, decisions, &pubkey) {
                            Ok(l) => break l,
                            e => assert!(busy(e)),
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    };
                    l.append(&key(), v2::TS, a_decision(|_| ())).unwrap();
                }
            });
        }
    });
    assert_eq!(verified(&d), "OK records=21 checkpoints=21");
}

#[test]
fn w7_the_doors_of_a_switched_ledger() {
    let (k, d) = (key(), dir("w7").join("l"));
    to_switch(&d).append(&k, v2::TS, acme()).unwrap();
    // a restore without the lock: it is a folder again
    std::fs::remove_dir_all(d.join(".lock")).unwrap();
    open(&d).append(&k, v2::TS, a_decision(|_| ())).unwrap();
    assert!(d.join(".lock").is_dir());
    // or an older program has made its file there since
    std::fs::remove_dir_all(d.join(".lock")).unwrap();
    std::fs::write(d.join(".lock"), "").unwrap();
    open(&d).append(&k, v2::TS, a_decision(|_| ())).unwrap();
    assert!(d.join(".lock").is_dir());
    assert_eq!(verified(&d), "OK records=3 checkpoints=3");
    // the header taken away: no writer goes on, whatever it wants to write
    std::fs::remove_file(d.join("ledger.id")).unwrap();
    assert_eq!(
        verified(&d),
        "OK records=3 checkpoints=3",
        "a reader needs none"
    );
    let before = all(&d);
    for r in [
        LedgerV2::open(&d, decisions, &k.pubkey_hex()),
        LedgerV2::open_to_switch(&d, decisions, &k.pubkey_hex()),
    ] {
        let e = format!("{:?}", r.unwrap_err());
        assert!(e.contains("ledger.id"), "{e}");
    }
    assert_eq!(all(&d), before);
}

#[test]
fn w8_a_ledger_that_breaks_a_rule_takes_no_record() {
    let k = key();
    let r = |v| v2::record(&k, &v);
    let names = r(v2::names(&k, "decisions", Some("acme"), false));
    let good = r(v2::decision(&k, 1, Some("acme"), false, "chat"));
    for (what, bad, why) in [
        (
            "version 1",
            v2::old_decision(&k, 1),
            "a version 1 record after",
        ),
        (
            "undefined",
            r(v2::decision(&k, 2, Some("acme"), false, "x-a")),
            "no record before it defines",
        ),
        ("no event", b"no record".to_vec(), "does not decode"),
        (
            "another kind",
            v2::old_work(&k, 1, Handle::BuilderAgent),
            "record 1",
        ),
    ] {
        let d = dir("w8").join("l");
        // another kind stands before the names, where no order rule is broken
        let records = if what == "another kind" {
            vec![v2::old_decision(&k, 1), bad, names.clone(), good.clone()]
        } else {
            vec![names.clone(), good.clone(), bad, good.clone()]
        };
        v2::put(&d, &k, &records);
        std::fs::write(d.join("ledger.id"), RECORDS_2_HEADER).unwrap();
        let before = all(&d);
        for r in [
            LedgerV2::open(&d, decisions, &k.pubkey_hex()),
            LedgerV2::open_to_switch(&d, decisions, &k.pubkey_hex()),
        ] {
            let e = format!("{:?}", r.unwrap_err());
            assert!(e.contains(why), "{what}: {e}");
        }
        assert_eq!(all(&d), before, "{what}");
    }
}

#[test]
fn w9_there_is_no_other_way_to_write_a_version_2_record() {
    let (k, top) = (key(), dir("w9"));
    let d = top.join("l");
    to_switch(&d).append(&k, v2::TS, acme()).unwrap();
    let before = all(&d);
    let sound = v2::record(&k, &v2::decision(&k, 1, Some("acme"), false, "chat"));
    assert!(append_record_v2(&top, "l", &k, &sound, v2::TS).is_err());
    let e = top.join("empty");
    let names = v2::record(&k, &v2::names(&k, "decisions", None, false));
    assert!(append_record_v2(&top, "empty", &k, &names, v2::TS).is_err());
    assert!(!e.join("records.log").exists());
    assert_eq!(all(&d), before);
}

#[test]
fn w10_a_work_ledger_has_its_own_words() {
    let (k, d) = (key(), dir("w10").join("l"));
    let mut l = LedgerV2::open_to_switch(&d, works, &k.pubkey_hex()).unwrap();
    let names = BodyV2::Names(owner(LedgerKind::Work, None, true));
    l.append(&k, v2::TS, names).unwrap();
    let work = |actor: &str| {
        BodyV2::Work(WorkV2 {
            whose: Whose {
                tenant: None,
                handle: None,
                synthetic: true,
            },
            actor: actor.into(),
            work: v2::meta(1),
        })
    };
    assert!(l.append(&k, v2::TS, work("x-bot")).is_err());
    let bot = a_word(WordList::Actor, "x-bot", Some("The night builder"));
    l.append(&k, v2::TS, bot).unwrap();
    l.append(&k, v2::TS, work("x-bot")).unwrap();
    assert!(l.append(&k, v2::TS, a_decision(|_| ())).is_err());
    drop(l);
    let line = verify_ledger(d.parent().unwrap(), "l", works, &k.pubkey_hex()).unwrap();
    assert_eq!(line, "OK records=3 checkpoints=3");
}

#[test]
fn w11_a_request_of_version_2_takes_the_words_of_its_ledger_and_no_names() {
    let whose = Whose {
        tenant: None,
        handle: None,
        synthetic: true,
    };
    let own = REQUEST.replace("nl_query", "x-loan-review");
    let (body, _) = decision_v2(&own, &whose).unwrap();
    let BodyV2::Decision(d) = body else { panic!() };
    assert_eq!((d.label.as_str(), &d.whose), ("x-loan-review", &whose));
    for (field, text) in [
        ("tenant", r#""acme""#),
        ("handle", r#""a""#),
        ("synthetic", "false"),
        ("tenant_text", r#""A text""#),
    ] {
        let named = REQUEST.replacen('{', &format!("{{\"{field}\":{text},"), 1);
        let e = decision_v2(&named, &whose).unwrap_err().to_string();
        assert_eq!(e, "unknown field", "{field}");
    }
}

#[test]
fn w12_a_program_that_wrote_version_1_records_writes_none_after_its_own_switch() {
    let (d, k) = (dir("w12"), key());
    let old = decision_fields(REQUEST, &k.pubkey_hex()).unwrap();
    // from the second on this process goes on with the ledger as it left it, without reading it again
    for i in 0..3 {
        assert_eq!(append(&d, "l", &k, &old).unwrap().index, i);
    }
    let refused = |records| {
        let before = all(&d.join("l"));
        for _ in 0..2 {
            let e = append(&d, "l", &k, &old).unwrap_err().to_string();
            assert!(e.contains("holds version 2 records"), "{e}");
        }
        assert_eq!(all(&d.join("l")), before);
        let line = verify_ledger(&d, "l", decisions, &k.pubkey_hex()).unwrap();
        assert_eq!(line, format!("OK records={records} checkpoints={records}"));
    };
    let next = |body, index| {
        let mut l = LedgerV2::open_to_switch(&d.join("l"), decisions, &k.pubkey_hex()).unwrap();
        assert_eq!(l.append(&k, v2::TS, body).unwrap().index, index);
    };
    next(acme(), 3);
    refused(4);
    next(a_decision(|_| ()), 4);
    refused(5);
}

#[test]
fn w13_what_a_stopped_writer_left_is_looked_at_before_the_switch() {
    let k = key();
    for uncovered in [1, 2] {
        let (d, more) = (dir("w13").join("l"), dir("w13").join("l"));
        v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
        let two = [v2::old_decision(&k, 2), v2::old_decision(&k, 3)];
        v2::put(&more, &k, &two[..uncovered]);
        // whole records, without the checkpoint that would cover them
        let mut lines = std::fs::read(d.join("records.log")).unwrap();
        lines.extend(std::fs::read(more.join("records.log")).unwrap());
        std::fs::write(d.join("records.log"), lines).unwrap();
        let mut l = to_switch(&d);
        let before = all(&d);
        let r = l.append(&k, v2::TS, acme());
        if uncovered == 1 {
            let r = r.unwrap();
            assert_eq!((r.index, r.set_aside.len()), (1, 1), "said, not dropped");
        } else {
            // one of the two could have been acknowledged: nothing is changed, and nothing is switched
            assert!(r.is_err());
            assert_eq!(all(&d), before);
        }
    }
}

#[test]
fn w14_a_header_that_came_since_the_ledger_was_opened_is_not_written_over() {
    let (k, d) = (key(), dir("w14").join("l"));
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    let mut store = FileStore::open_to_append_as(&d, &k.pubkey_hex()).unwrap();
    let id = format!(
        r#"{{"log_id":"{}","role":"evidence","format":3}}"#,
        "07".repeat(32)
    );
    std::fs::write(d.join("ledger.id"), &id).unwrap();
    let e = format!("{:?}", store.switch_to_version_2().unwrap_err());
    assert!(e.contains("names its log"), "{e}");
    assert_eq!(std::fs::read_to_string(d.join("ledger.id")).unwrap(), id);
    assert!(d.join(".lock").is_file());
}

#[test]
fn w15_a_ledger_that_lost_its_header_and_its_lock_is_refused_and_not_touched() {
    let (k, d) = (key(), dir("w15").join("l"));
    to_switch(&d).append(&k, v2::TS, acme()).unwrap();
    std::fs::remove_file(d.join("ledger.id")).unwrap();
    std::fs::remove_dir_all(d.join(".lock")).unwrap();
    let before = all(&d);
    let e = LedgerV2::open_to_switch(&d, decisions, &k.pubkey_hex()).unwrap_err();
    assert!(format!("{e:?}").contains("ledger.id"), "{e:?}");
    assert_eq!(all(&d), before);
}

#[test]
fn w16_what_stands_in_the_way_of_the_lock_folder_is_named_before_anything_is_written() {
    let k = key();
    type Put<'a> = &'a dyn Fn(&Path);
    let in_the_way: [(&str, Put); 2] = [
        ("a folder that holds something", &|p| {
            std::fs::create_dir(p).unwrap();
            std::fs::write(p.join("writer"), "").unwrap();
        }),
        ("a file that holds something", &|p| {
            std::fs::write(p, "text").unwrap()
        }),
    ];
    for (what, put) in in_the_way {
        let d = dir("w16").join("l");
        v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
        put(&d.join(".lock.swap"));
        let mut l = to_switch(&d);
        let before = all(&d);
        for _ in 0..2 {
            let e = l.append(&k, v2::TS, acme()).unwrap_err().to_string();
            assert!(e.contains(".lock.swap"), "{what}: {e}");
            assert_eq!(all(&d), before, "{what}");
        }
        drop(l);
        // version 1 records go on, and the change is made once the way is free
        let old = decision_fields(REQUEST, &k.pubkey_hex()).unwrap();
        append_v2(d.parent().unwrap(), "l", &k, &old).unwrap();
        std::fs::rename(d.join(".lock.swap"), d.parent().unwrap().join("aside")).unwrap();
        assert_eq!(to_switch(&d).append(&k, v2::TS, acme()).unwrap().index, 2);
        assert_eq!(verified(&d), "OK records=3 checkpoints=3", "{what}");
    }
}

// Unix only: makes links
#[cfg(unix)]
#[test]
fn w17_no_lock_is_taken_through_a_link() {
    use std::os::unix::fs::symlink;
    let k = key();
    for link in [".lock", ".lock/writer", ".lock.swap"] {
        for switched in [false, true] {
            if link == ".lock/writer" && !switched {
                continue;
            }
            let top = dir("w17");
            let (d, away) = (top.join("l"), top.join("away"));
            v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
            if switched {
                to_switch(&d).append(&k, v2::TS, acme()).unwrap();
            }
            std::fs::create_dir(&away).unwrap();
            std::fs::write(away.join("writer"), "").unwrap();
            let _ = std::fs::rename(d.join(link), top.join("aside"));
            // to a folder, or for the file in the lock folder to a file
            let to = if link == ".lock/writer" {
                away.join("writer")
            } else {
                away.clone()
            };
            symlink(&to, d.join(link)).unwrap();
            let before = (all(&d), all(&away));
            let r = LedgerV2::open_to_switch(&d, decisions, &k.pubkey_hex())
                .map_err(|e| format!("{e:?}"))
                .and_then(|mut l| {
                    let body = if switched { a_decision(|_| ()) } else { acme() };
                    l.append(&k, v2::TS, body).map_err(|e| e.to_string())
                });
            let e = r.expect_err(link);
            assert!(e.contains("a link"), "{link}, {switched}: {e}");
            assert_eq!((all(&d), all(&away)), before, "{link}, {switched}");
        }
    }
}

#[test]
fn w18_a_lock_folder_over_version_1_records_without_a_header_is_said_as_it_is() {
    let (k, d) = (key(), dir("w18").join("l"));
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    std::fs::remove_file(d.join(".lock")).unwrap();
    std::fs::create_dir(d.join(".lock")).unwrap();
    let e = LedgerV2::open_to_switch(&d, decisions, &k.pubkey_hex()).unwrap_err();
    let e = format!("{e:?}");
    assert!(e.contains("its header (ledger.id) is gone"), "{e}");
    assert!(!e.contains("holds version 2 records"), "{e}");
    // with the header back the change is finished
    std::fs::write(d.join("ledger.id"), RECORDS_2_HEADER).unwrap();
    assert_eq!(to_switch(&d).append(&k, v2::TS, acme()).unwrap().index, 1);
}

/// The way of a change that is made already is not what the thing at `.lock.swap` stands in.
#[test]
fn w19_beside_the_lock_of_a_changed_ledger_nothing_is_said_of_a_change() {
    let (k, d) = (key(), dir("w19").join("l"));
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    std::fs::write(d.join(".lock.swap"), "text").unwrap();
    let mut l = to_switch(&d);
    let e = l.append(&k, v2::TS, acme()).unwrap_err().to_string();
    assert!(e.contains("needs room") && !e.contains("already"), "{e}");
    std::fs::remove_file(d.join(".lock.swap")).unwrap();
    l.append(&k, v2::TS, acme()).unwrap();
    std::fs::write(d.join(".lock.swap"), "text").unwrap();
    let before = all(&d);
    let e = l
        .append(&k, v2::TS, a_decision(|_| ()))
        .unwrap_err()
        .to_string();
    assert!(e.contains(".lock.swap"), "{e}");
    assert!(e.contains("takes version 2 records already"), "{e}");
    assert!(!e.contains("needs room"), "{e}");
    assert_eq!(all(&d), before);
}

/// What the page of the limits says of a lock that is a link is so for a ledger of version 1 records and its writers too.
// Unix only: makes links
#[cfg(unix)]
#[test]
fn w20_no_writer_of_version_1_records_takes_a_lock_through_a_link() {
    let k = key();
    let top = dir("w20");
    let d = top.join("l");
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    let away = top.join("away");
    std::fs::rename(d.join(".lock"), &away).unwrap();
    std::os::unix::fs::symlink(&away, d.join(".lock")).unwrap();
    let before = all(&d);
    let old = decision_fields(REQUEST, &k.pubkey_hex()).unwrap();
    for r in [append(&top, "l", &k, &old), append_v2(&top, "l", &k, &old)] {
        let e = r.unwrap_err().to_string();
        assert!(e.contains("a link"), "{e}");
    }
    assert_eq!(all(&d), before);
}

/// Signs `good` times and then fails, as a key in a cloud does when a call is lost.
struct FailsAfter {
    k: Probe,
    good: std::cell::Cell<usize>,
}
impl entropa_core::CheckpointSigner for FailsAfter {
    fn algorithm(&self) -> &'static str {
        "ML-DSA-65"
    }
    fn pubkey_hex(&self) -> String {
        self.k.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, entropa_core::SignError> {
        if self.good.get() == 0 {
            return Err(entropa_core::SignError::Backend("no answer".into()));
        }
        self.good.set(self.good.get() - 1);
        Ok(self.k.sign_hex(msg))
    }
}

#[test]
fn w21_a_signature_that_fails_changes_nothing_whichever_of_the_two_it_is() {
    let k = key();
    for left_behind in [false, true] {
        for good in [0, 1] {
            let d = dir("w21").join("l");
            v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
            if left_behind {
                // a stopped writer left a record without its checkpoint
                v2::write(&d, &[v2::old_decision(&k, 2)], &[]);
            }
            let was = all(&d);
            let bad = FailsAfter {
                k: key(),
                good: good.into(),
            };
            let e = to_switch(&d).append(&bad, v2::TS, acme()).unwrap_err();
            assert!(e.to_string().contains("no answer"), "{e}");
            assert_eq!(all(&d), was, "names, {good} good, {left_behind}");
            // the same in a ledger that was changed already
            to_switch(&d).append(&k, v2::TS, acme()).unwrap();
            if left_behind {
                v2::write(
                    &d,
                    &[v2::record(
                        &k,
                        &v2::decision(&k, 9, Some("acme"), false, "chat"),
                    )],
                    &[],
                );
            }
            let was = all(&d);
            let bad = FailsAfter {
                k: key(),
                good: good.into(),
            };
            assert!(open(&d).append(&bad, v2::TS, a_decision(|_| ())).is_err());
            assert_eq!(all(&d), was, "a decision, {good} good, {left_behind}");
            open(&d).append(&k, v2::TS, a_decision(|_| ())).unwrap();
            verified(&d);
        }
    }
}
