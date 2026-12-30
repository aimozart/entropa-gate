//! A writer signs its next checkpoint over what the ledger holds, so every full open for an append first asks whether the last
//! checkpoint there is one of the node's own key. If not, nothing is moved, set aside or written. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::sign_v2;
use entropa_core::transparency_log::{encode_record, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::{EventFields, FileStore, Kind};
use entropa_nodecore::{
    append, append_record_v2, append_record_v2_to, append_v2, append_v2_to, decision_fields,
    verify_ledger, NodeError, Receipt,
};
use std::path::{Path, PathBuf};

const TITLE: &str = "docs/RUNBOOK-FAILURES.md, \"A last checkpoint this node did not sign\"";

fn own() -> Probe {
    Probe::from_signing_key_hex(&"0f".repeat(32)).unwrap()
}
fn other() -> Probe {
    Probe::from_signing_key_hex(&"1f".repeat(32)).unwrap()
}
fn new_dir(tag: &str) -> PathBuf {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("last-cp-{tag}-{of_this_run}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn fields(n: u64) -> EventFields {
    let r = format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic {n}","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":{}}}"#,
        1_800_000_000 + n
    );
    decision_fields(&r, &own().pubkey_hex()).unwrap()
}
fn raw() -> Vec<u8> {
    encode_record("one more", Some("test")).unwrap()
}
fn verify(d: &Path) -> Result<String, String> {
    let accept = |k| k == Kind::PlatinumDecision;
    verify_ledger(d, "ledger", accept, &own().pubkey_hex()).map_err(|e| e.to_string())
}
/// The store for the two ways that are given one; with the plain opening too, so that none is a way round.
fn plain(d: &Path) -> FileStore {
    FileStore::open(&d.join("ledger")).unwrap()
}
type Append = fn(&Path) -> Result<Receipt, NodeError>;
/// Every way there is to append.
const WAYS: [(&str, Append); 5] = [
    ("append", |d| append(d, "ledger", &own(), &fields(90))),
    ("append_v2", |d| append_v2(d, "ledger", &own(), &fields(91))),
    ("append_record_v2", |d| {
        append_record_v2(d, "ledger", &own(), &raw(), 1_800_000_099)
    }),
    ("append_v2_to", |d| {
        append_v2_to(&mut plain(d), &own(), &fields(92))
    }),
    ("append_record_v2_to", |d| {
        append_record_v2_to(&mut plain(d), &own(), &raw(), 1_800_000_099)
    }),
];
fn lines(p: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(p).unwrap();
    text.split_inclusive('\n').map(str::to_string).collect()
}
fn files(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(d.join("ledger"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap() != ".lock")
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect();
    v.sort();
    v
}
/// One checkpoint line over the first `size` records of the ledger, with the right root, in format `v` by `key`; with `zeros` its
/// signature is replaced.
fn checkpoint(d: &Path, size: usize, v: u8, key: &Probe, zeros: bool) -> String {
    let mut log = TransparencyLog::new();
    for l in &lines(&d.join("ledger/records.log"))[..size] {
        log.append(&hex::decode(l.trim_end()).unwrap());
    }
    let time = 1_800_000_050;
    let root = log.root().unwrap();
    let text = if v == 1 {
        serde_json::to_string(&log.checkpoint(key, time)).unwrap()
    } else {
        serde_json::to_string(&sign_v2(key, 1, &[0; 32], &root, size, time).unwrap()).unwrap()
    };
    if !zeros {
        return format!("{text}\n");
    }
    let signed: serde_json::Value = serde_json::from_str(&text).unwrap();
    let signature = signed["signature"].as_str().unwrap();
    format!(
        "{}\n",
        text.replace(signature, &"0".repeat(signature.len()))
    )
}
fn refused(what: &str, r: Result<Receipt, NodeError>) {
    match r {
        Err(NodeError::Verify(m)) => {
            assert!(m.contains(TITLE), "{what}: {m}");
            assert!(m.contains("ledger/checkpoints.log"), "{what}: {m}");
        }
        other => panic!("{what}: {other:?}"),
    }
}

#[test]
fn lc1_no_append_builds_on_a_last_checkpoint_the_node_did_not_sign() {
    for (way, go) in WAYS {
        for (v, key, zeros, by) in [
            (1, other(), false, "v1, another key"),
            (1, own(), true, "v1, a signature of zeros"),
            (2, other(), false, "v2, another key"),
            (2, own(), true, "v2, a signature of zeros"),
        ] {
            for order in ["as written", "changed"] {
                let what = format!("{way}, {by}, order {order}");
                let d = new_dir("lc1");
                for i in 0..4 {
                    append_v2(&d, "ledger", &own(), &fields(i)).unwrap();
                }
                let rec = d.join("ledger/records.log");
                if order == "changed" {
                    let mut r = lines(&rec);
                    r.swap(1, 2);
                    std::fs::write(&rec, r.concat()).unwrap();
                }
                let line = checkpoint(&d, 4, v, &key, zeros);
                std::fs::write(d.join("ledger/checkpoints.log"), line).unwrap();
                let before = files(&d);
                refused(&what, go(&d));
                assert_eq!(files(&d), before, "{what}");
            }
        }
    }
}

#[test]
fn lc2_nothing_is_moved_or_set_aside_before_the_look() {
    for (way, go) in WAYS {
        for tail in ["a whole record", "a cut record", "a cut checkpoint"] {
            let what = format!("{way}, {tail}");
            let d = new_dir("lc2");
            for i in 0..4 {
                append_v2(&d, "ledger", &own(), &fields(i)).unwrap();
            }
            let l = d.join("ledger");
            let cut = lines(&l.join("checkpoints.log"))[3][..40].to_string();
            let mut cps = checkpoint(&d, 3, 1, &other(), false);
            if tail == "a cut checkpoint" {
                cps.push_str(&cut);
            }
            std::fs::write(l.join("checkpoints.log"), cps).unwrap();
            if tail == "a cut record" {
                let r = lines(&l.join("records.log")).concat();
                std::fs::write(l.join("records.log"), &r[..r.len() - 9]).unwrap();
            }
            let before = files(&d);
            // the plain opening repairs a cut line itself, as it always did: with it only the append is judged
            let opens_plain = way.ends_with("_to") && tail != "a whole record";
            refused(&what, go(&d));
            if !opens_plain {
                assert_eq!(files(&d), before, "{what}");
            }
        }
    }
}

#[test]
fn lc3_a_ledger_of_the_nodes_own_key_takes_appends_as_before() {
    for (way, go) in WAYS {
        for first in [1, 2] {
            // a v1 checkpoint cannot follow a v2 one: refused for that, as before
            if way == "append" && first == 2 {
                continue;
            }
            let what = format!("{way} after v{first}");
            let d = new_dir("lc3");
            for i in 0..3 {
                let f = fields(i);
                if first == 1 {
                    append(&d, "ledger", &own(), &f).unwrap();
                } else {
                    append_v2(&d, "ledger", &own(), &f).unwrap();
                }
            }
            let r = go(&d).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(r.size, 4, "{what}");
            if !way.starts_with("append_record") {
                assert_eq!(verify(&d).unwrap(), "OK records=4 checkpoints=4", "{what}");
            }
        }
    }
}

/// The writer kept between appends knows the last checkpoint from having signed it: with another key it is not taken.
#[test]
fn lc4_another_key_in_the_same_process_is_refused_and_the_own_one_goes_on() {
    let d = new_dir("lc4");
    append_v2(&d, "ledger", &own(), &fields(0)).unwrap();
    append_v2(&d, "ledger", &own(), &fields(1)).unwrap();
    let before = files(&d);
    refused("v2", append_v2(&d, "ledger", &other(), &fields(2)));
    refused("v1", append(&d, "ledger", &other(), &fields(2)));
    assert_eq!(files(&d), before);
    append_v2(&d, "ledger", &own(), &fields(2)).unwrap();
    assert_eq!(verify(&d).unwrap(), "OK records=3 checkpoints=3");
}

/// A checkpoint of the node's own key that is not about these records: an older one, one of a later number, or one of another ledger
/// of the same key. Its signature is right, so the size, the root and the links have to refuse it, as they did before.
#[test]
fn lc5_a_checkpoint_of_the_own_key_over_other_records_carries_no_append() {
    let begin = |tag: &str, from: u64| {
        let d = new_dir(tag);
        for i in from..from + 4 {
            append_v2(&d, "ledger", &own(), &fields(i)).unwrap();
        }
        let l = d.join("ledger");
        let (r, c) = (
            lines(&l.join("records.log")),
            lines(&l.join("checkpoints.log")),
        );
        (d, r, c)
    };
    let (_, _, of_another_ledger) = begin("lc5-other", 40);
    for (way, go) in WAYS {
        for what in [
            "another ledger",
            "one of 4 records alone",
            "size 2 of 4",
            "size 3, order changed",
        ] {
            let (d, mut r, c) = begin("lc5", 0);
            let checkpoints = match what {
                "another ledger" => of_another_ledger.concat(),
                "one of 4 records alone" => c[3].clone(),
                "size 2 of 4" => c[..2].concat(),
                _ => {
                    r.swap(0, 1);
                    c[..3].concat()
                }
            };
            std::fs::write(d.join("ledger/records.log"), r.concat()).unwrap();
            std::fs::write(d.join("ledger/checkpoints.log"), checkpoints).unwrap();
            let before = files(&d);
            // the two that are given a store get none when it does not open
            if way.ends_with("_to") && FileStore::open(&d.join("ledger")).is_err() {
                continue;
            }
            assert!(go(&d).is_err(), "{way}, {what}");
            assert_eq!(files(&d), before, "{way}, {what}");
        }
    }
}

#[test]
fn lc6_a_line_that_names_the_own_key_and_is_signed_by_another_is_refused() {
    for (way, go) in WAYS {
        for v in [1, 2] {
            let d = new_dir("lc6");
            for i in 0..3 {
                append_v2(&d, "ledger", &own(), &fields(i)).unwrap();
            }
            let line = checkpoint(&d, 3, v, &other(), false);
            let line = line.replace(&other().pubkey_hex(), &own().pubkey_hex());
            std::fs::write(d.join("ledger/checkpoints.log"), line).unwrap();
            let before = files(&d);
            let r = go(&d);
            let says = "it names this key, but its signature does not fit";
            assert!(
                matches!(&r, Err(NodeError::Verify(m)) if m.contains(says)),
                "{way}, v{v}: {r:?}"
            );
            assert_eq!(files(&d), before, "{way}, v{v}");
        }
    }
}

/// What one look costs beside a full open: `cargo test --release .. -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn lc7_the_cost_of_the_look() {
    let d = new_dir("lc7");
    for i in 0..500 {
        append_v2(&d, "ledger", &own(), &fields(i)).unwrap();
    }
    let l = d.join("ledger");
    let (key, n) = (own().pubkey_hex(), 50);
    let time = |f: &dyn Fn()| {
        let start = std::time::Instant::now();
        (0..n).for_each(|_| f());
        start.elapsed() / n
    };
    let store = FileStore::open_read_only(&l).unwrap();
    let look = time(&|| store.last_checkpoint_is_of(&key).unwrap());
    let without = time(&|| drop(FileStore::open_to_append(&l).unwrap()));
    let with = time(&|| drop(FileStore::open_to_append_as(&l, &key).unwrap()));
    println!("500 records: one look {look:?}; an opening without it {without:?}, with it {with:?}");
}

/// A wrong key file after a restore: nothing is written under it, so the ledger still verifies under the key it was made with.
#[test]
fn lc8_a_writer_with_another_key_than_the_ledgers_leaves_it_as_it_was() {
    for first in [1, 2] {
        let d = new_dir("lc8");
        for i in 0..3 {
            if first == 1 {
                append(&d, "ledger", &own(), &fields(i)).unwrap();
            } else {
                append_v2(&d, "ledger", &own(), &fields(i)).unwrap();
            }
        }
        // a verify forgets the kept writer, as a new process has none
        let sound = verify(&d).unwrap();
        let before = files(&d);
        let given = |go: &dyn Fn(&mut FileStore) -> Result<Receipt, NodeError>| go(&mut plain(&d));
        let time = 1_800_000_099;
        let r = [
            append(&d, "ledger", &other(), &fields(9)),
            append_v2(&d, "ledger", &other(), &fields(9)),
            append_record_v2(&d, "ledger", &other(), &raw(), time),
            given(&|s| append_v2_to(s, &other(), &fields(9))),
            given(&|s| append_record_v2_to(s, &other(), &raw(), time)),
        ];
        for (n, r) in r.into_iter().enumerate() {
            let says = "it names another key";
            assert!(
                matches!(&r, Err(NodeError::Verify(m)) if m.contains(says)),
                "way {n}, v{first}: {r:?}"
            );
        }
        assert_eq!(files(&d), before, "v{first}");
        assert_eq!(verify(&d).unwrap(), sound, "v{first}");
    }
}
