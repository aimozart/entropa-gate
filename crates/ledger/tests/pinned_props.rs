//! Properties of the witness pin file and of the count of pinned statements, and a replay of the fuzz target's seeds against the
//! same oracles. PROPTEST_CASES sets the number of cases for a larger run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v3, CheckpointV3};
use entropa_core::merkle::{self, Hash};
use entropa_core::pqc::Probe;
use entropa_core::transparency_log::TransparencyLog;
use entropa_ledger::{
    verify_bundle_with_witnesses, FileStore, Generator, Handle, Keys, LedgerStore, MemoryStore,
};
use entropa_witness::{LogConfig, State, StateStore, StoreError, Witness};
use proptest::prelude::*;
use serde_json::json;
use std::sync::OnceLock;

include!("../fuzz/fuzz_targets/pin_file_check.rs");

const WITNESSES: usize = 4;

struct Empty;
impl StateStore for Empty {
    fn get(&self, _: &str) -> Result<Option<(State, String)>, StoreError> {
        Ok(None)
    }
    fn compare_and_swap(&self, _: &str, _: Option<&str>, _: &State) -> Result<(), StoreError> {
        Ok(())
    }
    fn record_equivocation(&self, _: &str, _: &str) -> Result<(), StoreError> {
        Ok(())
    }
}

/// What a statement is about, and so whether it counts for the bundle.
#[derive(Debug, Clone, Copy, PartialEq)]
enum About {
    /// This checkpoint of the bundle (the statement may name the bundle's ledger, or none).
    Checkpoint(usize),
    /// The same records under another log key: listed, never counted.
    OtherLog,
    /// It names a ledger that is not the bundle's (another id, another role, or one where the bundle names none): refused.
    OtherLedger,
}
struct Statement {
    text: String,
    witness: usize,
    about: About,
}
struct Known {
    bundle: Value,
    log_pin: String,
    keys: Vec<String>,
    statements: Vec<Statement>,
}
const LEDGER: Hash = [0x3c; 32];
const TS: u64 = 1_700_000_500;

/// A checkpoint over the first `n` records: the plain form, or the form that names a ledger and its role.
fn checkpoint(log: &Probe, records: &[Vec<u8>], n: usize, names: Option<(&Hash, &str)>) -> Value {
    let Some((ledger, role)) = names else {
        let mut t = TransparencyLog::new();
        records[..n].iter().for_each(|r| {
            t.append(r);
        });
        return json!(t.checkpoint(log, TS));
    };
    json!(v3(log, records, n, ledger, role, None))
}
fn v3(
    log: &Probe,
    records: &[Vec<u8>],
    n: usize,
    ledger: &Hash,
    role: &str,
    before: Option<&CheckpointV3>,
) -> CheckpointV3 {
    let leaves: Vec<Hash> = records[..n].iter().map(|r| merkle::leaf_hash(r)).collect();
    let root = merkle::root(&leaves).unwrap();
    let (counter, prev) = before.map_or((1, [0; 32]), |c| (c.counter + 1, c.chain_digest()));
    sign_v3(log, ledger, role, counter, &prev, &root, n, TS).unwrap()
}

impl Known {
    /// A good bundle without statements, and statements to put in it. `named`: the bundle names its ledger.
    fn made(named: bool) -> Known {
        let mut g = Generator::new(
            21,
            include_str!("../../../policies/entropa.cedarschema"),
            include_str!("../../../policies/entropa.cedar"),
        )
        .unwrap();
        let mut store = MemoryStore::default();
        g.run(&mut store, 1, 1_700_000_000).unwrap();
        let records: Vec<Vec<u8>> = (0..store.len()).map(|i| store.record(i).unwrap()).collect();
        let all = records.len();
        // made-up keys for tests only
        let made = |b: u8| Probe::from_signing_key_hex(&hex(b).repeat(32)).unwrap();
        let keys = Keys::from_seed(21).unwrap();
        let log = keys.probe(Handle::LogSigner).unwrap();
        let other_log = made(0xa7);
        let ours = Some((&LEDGER, "decisions"));
        let mut kinds = Vec::new();
        let exported = if named {
            let a = v3(log, &records, all / 2, &LEDGER, "decisions", None);
            let b = v3(log, &records, all, &LEDGER, "decisions", Some(&a));
            kinds.extend([
                (About::Checkpoint(0), log, all / 2, None),
                (About::Checkpoint(0), log, all / 2, ours),
                (About::Checkpoint(1), log, all, ours),
                (About::OtherLog, &other_log, all, ours),
                (
                    About::OtherLedger,
                    log,
                    all,
                    Some((&[0x4d; 32], "decisions")),
                ),
                (About::OtherLedger, log, all, Some((&LEDGER, "approvals"))),
            ]);
            g.export_bundle(&file_store(&records, &[a, b])).unwrap()
        } else {
            for (i, c) in store.checkpoints().iter().enumerate() {
                kinds.push((About::Checkpoint(i), log, c.size, None));
            }
            kinds.push((About::OtherLedger, log, all, ours));
            g.export_bundle(&store).unwrap()
        };
        kinds.push((About::OtherLog, &other_log, all, None));
        let mut bundle: Value = serde_json::from_str(&exported).unwrap();
        bundle["witnesses"] = json!([]);
        assert_eq!(!bundle["log"]["ledger_id"].is_null(), named);
        let mut statements = Vec::new();
        for (about, log, n, names) in kinds {
            let id = log_id_for(&log.pubkey_hex());
            let cp = checkpoint(log, &records, n, names);
            let v = if names.is_some() { 2 } else { 1 };
            let body = json!({"v":v,"log_id":id,"checkpoint":cp,"consistency":[]}).to_string();
            for witness in 0..WITNESSES {
                let known = LogConfig {
                    log_id: id.clone(),
                    pubkey_hex: log.pubkey_hex(),
                    allow_first: true,
                };
                let mut w = Witness::new(vec![known], Empty, made(0xc0 + witness as u8)).unwrap();
                if let Some((ledger, _)) = names {
                    let ledger: String = ledger.iter().map(|b| hex(*b)).collect();
                    w = w.with_v3_ledgers(&id, &[ledger]).unwrap();
                }
                let text = w.cosign(&body, TS + 1).unwrap();
                let st: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(st["ledger_id"].is_string(), names.is_some(), "{st}");
                statements.push(Statement {
                    text,
                    witness,
                    about,
                });
            }
        }
        Known {
            bundle,
            log_pin: log_id_for(&log.pubkey_hex()).chars().take(16).collect(),
            keys: (0..WITNESSES)
                .map(|w| made(0xc0 + w as u8).pubkey_hex())
                .collect(),
            statements,
        }
    }
}
/// A ledger directory that names its ledger, with these checkpoints.
fn file_store(records: &[Vec<u8>], checkpoints: &[CheckpointV3]) -> FileStore {
    // a directory of its own: one left by an earlier run is never used again
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let d = (0..)
        .map(|n| tmp.join(format!("pinned-props-{}-{n}", std::process::id())))
        .find(|d| std::fs::create_dir(d).is_ok())
        .unwrap();
    let mut s = FileStore::open(&d).unwrap();
    records.iter().for_each(|r| {
        s.append(r).unwrap();
    });
    drop(s);
    let lines: String = checkpoints
        .iter()
        .map(|c| serde_json::to_string(c).unwrap() + "\n")
        .collect();
    std::fs::write(d.join("checkpoints.log"), lines).unwrap();
    let id: String = LEDGER.iter().map(|b| hex(*b)).collect();
    let header = format!(r#"{{"log_id":"{id}","role":"decisions","format":3}}"#);
    std::fs::write(d.join("ledger.id"), header).unwrap();
    FileStore::open_read_only(&d).unwrap()
}
fn hex(b: u8) -> String {
    format!("{b:02x}")
}

/// The input as a choice of pinned keys and of statements put in a good bundle, in any order and any number of times: the counts are
/// those worked out here from the choice alone. And a pinned statement with one byte changed: the bundle is refused.
fn check(k: &Known, data: &[u8]) {
    if let [pinned, rest @ ..] = data {
        check_counts(k, usize::from(*pinned), &rest[..rest.len().min(6)]);
    }
    if let [a, b, x, which, ..] = data {
        let s = &k.statements[usize::from(*which) % k.statements.len()];
        let mut bytes = s.text.clone().into_bytes();
        let pos = (usize::from(*a) << 8 | usize::from(*b)) % bytes.len();
        bytes[pos] ^= (*x).max(1);
        if let Ok(changed) = String::from_utf8(bytes) {
            let pins = pin_file(k, 1 << s.witness).1;
            let r = verify_bundle_with_witnesses(&with(k, vec![changed]), &k.log_pin, &pins);
            assert!(r.is_err(), "statement byte {pos} changed");
        }
    }
}

/// The pin file of the keys whose bit is set.
fn pin_file(k: &Known, set: usize) -> (Vec<usize>, WitnessPins) {
    let chosen: Vec<usize> = (0..WITNESSES).filter(|w| set >> w & 1 == 1).collect();
    let list: Vec<Value> = chosen
        .iter()
        .map(|w| json!({"key_id": log_id_for(&k.keys[*w]), "pubkey_hex": k.keys[*w]}))
        .collect();
    let pins = WitnessPins::from_json(&json!({"witnesses": list}).to_string());
    // no key pinned is not a pin file; the empty set stands for it
    assert_eq!(pins.is_err(), chosen.is_empty());
    (chosen, pins.unwrap_or_default())
}
fn with(k: &Known, statements: Vec<String>) -> String {
    let mut b = k.bundle.clone();
    b["witnesses"] = json!(statements);
    b.to_string()
}

fn check_counts(k: &Known, set: usize, picks: &[u8]) {
    let (chosen, pins) = pin_file(k, set);
    let picked: Vec<&Statement> = picks
        .iter()
        .map(|p| &k.statements[usize::from(*p) % k.statements.len()])
        .collect();
    let counts =
        |s: &&&Statement| chosen.contains(&s.witness) && matches!(s.about, About::Checkpoint(_));
    let distinct: BTreeSet<_> = picked
        .iter()
        .filter(counts)
        .map(|s| match s.about {
            About::Checkpoint(i) => (s.witness, Some(i)),
            _ => (s.witness, None),
        })
        .collect();
    let heard: BTreeSet<_> = distinct.iter().map(|(w, _)| *w).collect();
    let mut silent: Vec<String> = chosen
        .iter()
        .filter(|w| !heard.contains(w))
        .map(|w| log_id_for(&k.keys[*w]).chars().take(16).collect())
        .collect();
    silent.sort();
    let text = with(k, picked.iter().map(|s| s.text.clone()).collect());
    let r = verify_bundle_with_witnesses(&text, &k.log_pin, &pins);
    if picked.iter().any(|s| s.about == About::OtherLedger) {
        assert!(
            r.is_err(),
            "a statement for another ledger was let in: picks {picks:?}"
        );
        return;
    }
    let r = r.expect("a good bundle");
    assert_eq!(r.report.witnesses, picked.len());
    assert_eq!(
        r.witnesses_pinned,
        distinct.len(),
        "pinned {chosen:?}, picks {picks:?}"
    );
    assert_eq!(
        r.witnesses_unknown,
        picked.iter().filter(|s| !counts(s)).count()
    );
    assert_eq!(r.pinned_without_statement, silent);
}

/// The bundle that names no ledger, and the one that does.
fn known() -> &'static [Known; 2] {
    static KNOWN: OnceLock<[Known; 2]> = OnceLock::new();
    KNOWN.get_or_init(|| [Known::made(false), Known::made(true)])
}

#[test]
fn pp0_every_seed_meets_the_oracles_and_only_the_valid_pin_files_are_taken() {
    let mut n = 0;
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/pin_file");
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let valid = p
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("valid");
        assert_eq!(
            check_pin_file(&std::fs::read_to_string(&p).unwrap()),
            valid,
            "{}",
            p.display()
        );
        n += 1;
    }
    assert!(n >= 5, "only {n} seeds");
}

#[test]
fn pp1_every_pair_of_statements_is_counted_right_under_every_choice_of_pins() {
    let [plain, named] = known();
    let checkpoints = |k: &Known| {
        let all = k.statements.iter().map(|s| s.about);
        let mut seen: Vec<About> = all.filter(|a| matches!(a, About::Checkpoint(_))).collect();
        seen.dedup();
        seen.len()
    };
    assert!(checkpoints(plain) >= 2 && checkpoints(named) >= 2);
    std::thread::scope(|s| {
        // in the bundle that names its ledger, the pairs of the first two witnesses
        for (k, witnesses) in [(plain, WITNESSES), (named, 2)] {
            for set in [0, 1, 5, 15] {
                s.spawn(move || {
                    let of = |i: &u8| k.statements[usize::from(*i)].witness < witnesses;
                    let n = u8::try_from(k.statements.len()).unwrap();
                    for a in (0..n).filter(of) {
                        for b in (0..n).filter(of) {
                            check_counts(k, set, &[a, b]);
                        }
                    }
                });
            }
        }
    });
}

proptest! {
    #[test]
    fn pp2_any_input_meets_the_oracles(named in any::<bool>(), data in proptest::collection::vec(any::<u8>(), 0..40)) {
        check(&known()[usize::from(named)], &data);
    }
}
