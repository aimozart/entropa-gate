//! Properties of the witness pin file and of the count of pinned statements, and a replay of the fuzz target's seeds against the
//! same oracles. PROPTEST_CASES sets the number of cases for a larger run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::pqc::Probe;
use entropa_core::transparency_log::TransparencyLog;
use entropa_ledger::{
    verify_bundle_with_witnesses, Generator, Handle, Keys, LedgerStore, MemoryStore,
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

struct Statement {
    text: String,
    witness: usize,
    /// Which checkpoint of the bundle; none for a statement about another log.
    checkpoint: Option<usize>,
}
struct Known {
    bundle: Value,
    log_pin: String,
    keys: Vec<String>,
    statements: Vec<Statement>,
}
impl Known {
    fn made() -> Known {
        let mut g = Generator::new(
            21,
            include_str!("../../../policies/entropa.cedarschema"),
            include_str!("../../../policies/entropa.cedar"),
        )
        .expect("a generator");
        let mut store = MemoryStore::default();
        g.run(&mut store, 1, 1_700_000_000).expect("generated");
        let mut bundle: Value =
            serde_json::from_str(&g.export_bundle(&store).expect("exported")).expect("JSON");
        bundle["witnesses"] = json!([]);
        // made-up keys for tests only
        let made = |b: u8| Probe::from_signing_key_hex(&hex(b).repeat(32)).expect("a key");
        let keys = Keys::from_seed(21).expect("keys");
        let log = keys.probe(Handle::LogSigner).expect("the log key");
        let sizes: Vec<usize> = store.checkpoints().iter().map(|c| c.size).collect();
        let last = *sizes.last().expect("a checkpoint");
        let mut kinds = vec![(None, last)];
        kinds.extend(sizes.iter().copied().enumerate().map(|(i, n)| (Some(i), n)));
        let mut statements = Vec::new();
        for (checkpoint, size) in kinds {
            let other = made(0xa7);
            let log = if checkpoint.is_some() { log } else { &other };
            let id = log_id_for(&log.pubkey_hex());
            let mut t = TransparencyLog::new();
            for i in 0..size {
                t.append(&store.record(i).expect("a record"));
            }
            let cp = t.checkpoint(log, 1_700_000_500);
            let body =
                json!({"v":1,"log_id":id,"checkpoint":cp,"consistency":Vec::<String>::new()});
            for w in 0..WITNESSES {
                let known = LogConfig {
                    log_id: id.clone(),
                    pubkey_hex: log.pubkey_hex(),
                    allow_first: true,
                };
                let text = Witness::new(vec![known], Empty, made(0xc0 + w as u8))
                    .expect("a witness")
                    .cosign(&body.to_string(), 1_700_000_501)
                    .expect("cosigned");
                statements.push(Statement {
                    text,
                    witness: w,
                    checkpoint,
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
    let counts = |s: &&&Statement| chosen.contains(&s.witness) && s.checkpoint.is_some();
    let distinct: BTreeSet<_> = picked
        .iter()
        .filter(counts)
        .map(|s| (s.witness, s.checkpoint))
        .collect();
    let heard: BTreeSet<_> = distinct.iter().map(|(w, _)| *w).collect();
    let mut silent: Vec<String> = chosen
        .iter()
        .filter(|w| !heard.contains(w))
        .map(|w| log_id_for(&k.keys[*w]).chars().take(16).collect())
        .collect();
    silent.sort();
    let text = with(k, picked.iter().map(|s| s.text.clone()).collect());
    let r = verify_bundle_with_witnesses(&text, &k.log_pin, &pins).expect("a good bundle");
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

fn known() -> &'static Known {
    static KNOWN: OnceLock<Known> = OnceLock::new();
    KNOWN.get_or_init(Known::made)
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
    let k = known();
    let checkpoints = k.statements.len() / WITNESSES - 1;
    assert!(checkpoints >= 2, "the bundle has {checkpoints} checkpoints");
    let n = u8::try_from(k.statements.len()).unwrap();
    std::thread::scope(|s| {
        for set in [0, 1, 5, 15] {
            s.spawn(move || {
                for (a, b) in (0..n).flat_map(|a| (0..n).map(move |b| (a, b))) {
                    check_counts(k, set, &[a, b]);
                }
            });
        }
    });
}

proptest! {
    #[test]
    fn pp2_any_input_meets_the_oracles(data in proptest::collection::vec(any::<u8>(), 0..40)) {
        check(known(), &data);
    }
}
