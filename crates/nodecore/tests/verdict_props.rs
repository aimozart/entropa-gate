//! The verdict on a ledger directory somebody else sends. Ledgers this key signed, one it signed for another use and one another key
//! signed are cut, mixed and damaged at random; whatever is still called OK must be what the key signed: every record one of its
//! records, every checkpoint one of its checkpoints over exactly these records, the last one over them all. The reader of a directory
//! and the reader of the same bytes must agree. PROPTEST_CASES sets the number of cases for a larger run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v3, AnyCheckpoint};
use entropa_core::merkle::{leaf_hash, root, Hash};
use entropa_core::Probe;
use entropa_ledger::{Kind, LedgerStore, MemoryStore};
use entropa_nodecore::{
    append, append_record_v2, append_v2, decision_fields, evidence_event, verify_ledger,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use serde_json::Value;
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::OnceLock;

const LOG: Hash = [0x3c; 32];
const SUB: &str = "evidence-ledger";
const EACH: usize = 4;

/// The three files with lines, and the header.
#[derive(Clone, Debug, Default, PartialEq)]
struct Files {
    lines: [Vec<Vec<u8>>; 3],
    header: Option<String>,
}
const NAMES: [&str; 3] = ["records.log", "checkpoints.log", "witnesses.log"];

impl Files {
    fn bytes(&self, f: usize) -> Vec<u8> {
        self.lines[f].concat()
    }
    /// The first `n` records and the checkpoints that cover no more: a state the ledger once had.
    fn first(&self, n: usize) -> Files {
        let mut out = self.clone();
        out.lines[0].truncate(n);
        out.lines[1].retain(|l| size_of(l) <= n);
        out
    }
}
fn size_of(line: &[u8]) -> usize {
    let v: Value = serde_json::from_slice(line).unwrap();
    usize::try_from(v["size"].as_u64().unwrap()).unwrap()
}

struct Known {
    pubkey: String,
    /// 0 v1 checkpoints, 1 v2, 2 v2 then one v3, 3 signed by this key for decisions, 4 signed by another key,
    /// 5 events that another key signed, under checkpoints of this one.
    ledgers: Vec<Files>,
}
static SEQ: AtomicU64 = AtomicU64::new(0);
fn scratch() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "verdict-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, SeqCst)
    ));
    std::fs::create_dir_all(d.join(SUB)).unwrap();
    d
}
fn read(d: &Path) -> Files {
    let lines = NAMES.map(|f| {
        let b = std::fs::read(d.join(SUB).join(f)).unwrap_or_default();
        b.split_inclusive(|c| *c == b'\n')
            .map(<[u8]>::to_vec)
            .collect()
    });
    Files {
        lines,
        header: None,
    }
}
fn known() -> &'static Known {
    static K: OnceLock<Known> = OnceLock::new();
    K.get_or_init(|| {
        let key = |b: u8| Probe::from_signing_key_hex(&format!("{b:02x}").repeat(32)).unwrap();
        let (ours, other) = (key(4), key(5));
        let make = |p: &Probe, tag: &str, v1: bool, decisions: bool| {
            let d = scratch();
            for i in 0..EACH {
                let ts = 1_800_000_000 + i;
                let f = if decisions {
                    decision_fields(&format!(r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"{tag}","output":"o","run_id":"{i}","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":{ts}}}"#), &p.pubkey_hex())
                } else {
                    evidence_event(&format!(r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"{tag}","run_id":"{i:064x}","ts":{ts}}}"#), &p.pubkey_hex())
                }
                .unwrap();
                if v1 {
                    append(&d, SUB, p, &f).unwrap();
                } else {
                    append_v2(&d, SUB, p, &f).unwrap();
                }
            }
            read(&d)
        };
        let v1 = make(&ours, "one", true, false);
        let v2 = make(&ours, "two", false, false);
        // a ledger of its own (not the v2 one continued), so that no line of the one belongs to the other
        let mut v3 = make(&ours, "three", false, false);
        let store = MemoryStore::from_ledger_bytes(&v3.bytes(0), &v3.bytes(1), b"", None).unwrap();
        let Some(AnyCheckpoint::V2(last)) = store.any_checkpoints().last().cloned() else {
            panic!("no v2 checkpoint")
        };
        let cp = sign_v3(
            &ours,
            &LOG,
            "evidence",
            last.counter + 1,
            &last.chain_digest(),
            &last.root,
            last.size,
            last.timestamp + 1,
        )
        .unwrap();
        v3.lines[1].push(format!("{}\n", serde_json::to_string(&cp).unwrap()).into_bytes());
        v3.header = Some(header(LOG, "evidence"));
        let decisions = make(&ours, "four", false, true);
        let foreign = make(&other, "five", false, false);
        let d = scratch();
        for (i, l) in foreign.lines[0].iter().enumerate() {
            let event = hex::decode(l.trim_ascii_end()).unwrap();
            append_record_v2(&d, SUB, &ours, &event, 1_800_000_000 + i as u64).unwrap();
        }
        let taken = read(&d);
        Known { pubkey: ours.pubkey_hex(), ledgers: vec![v1, v2, v3, decisions, foreign, taken] }
    })
}
fn header(id: Hash, role: &str) -> String {
    format!(
        r#"{{"log_id":"{}","role":"{role}","format":3}}"#,
        hex::encode(id)
    )
}

#[derive(Clone, Debug)]
enum Op {
    /// Back to the first `n` records (and their checkpoints).
    First(usize),
    Drop(usize, usize),
    Double(usize, usize),
    Swap(usize, usize, usize),
    /// A line of another ledger in place of line `i`, or before it.
    Take {
        file: usize,
        i: usize,
        from: usize,
        line: usize,
        replace: bool,
    },
    /// The whole file of another ledger.
    Other(usize, usize),
    Flip {
        file: usize,
        i: usize,
        at: usize,
        bit: u8,
    },
    /// The last bytes of the file are gone.
    Cut(usize, usize),
    Header(usize),
    Witness(usize),
}
fn apply(f: &mut Files, op: &Op) {
    let k = known();
    let at = |v: &Vec<Vec<u8>>, i: usize| i % v.len().max(1);
    match *op {
        Op::First(n)
            if f.lines[1]
                .iter()
                .all(|l| serde_json::from_slice::<Value>(l).is_ok_and(|v| v["size"].is_u64())) =>
        {
            *f = f.first(n)
        }
        Op::First(_) => {}
        Op::Drop(file, i) => {
            let i = at(&f.lines[file], i);
            if i < f.lines[file].len() {
                f.lines[file].remove(i);
            }
        }
        Op::Double(file, i) => {
            let i = at(&f.lines[file], i);
            if let Some(l) = f.lines[file].get(i).cloned() {
                f.lines[file].insert(i, l);
            }
        }
        Op::Swap(file, i, j) => {
            let (i, j) = (at(&f.lines[file], i), at(&f.lines[file], j));
            if !f.lines[file].is_empty() {
                f.lines[file].swap(i, j);
            }
        }
        Op::Take {
            file,
            i,
            from,
            line,
            replace,
        } => {
            let pool = &k.ledgers[from].lines[file];
            if pool.is_empty() {
                return;
            }
            let l = pool[line % pool.len()].clone();
            let i = at(&f.lines[file], i);
            if replace && i < f.lines[file].len() {
                f.lines[file][i] = l;
            } else {
                f.lines[file].insert(i, l);
            }
        }
        Op::Other(file, from) => f.lines[file].clone_from(&k.ledgers[from].lines[file]),
        Op::Flip {
            file,
            i,
            at: byte,
            bit,
        } => {
            let i = at(&f.lines[file], i);
            if let Some(l) = f.lines[file].get_mut(i) {
                let n = l.len().max(1);
                if let Some(b) = l.get_mut(byte % n) {
                    *b ^= 1 << bit;
                }
            }
        }
        Op::Cut(file, n) => {
            if let Some(l) = f.lines[file].last_mut() {
                l.truncate(l.len().saturating_sub(n));
            }
        }
        Op::Header(n) => {
            f.header = match n {
                0 => None,
                1 => Some(header(LOG, "evidence")),
                2 => Some(header([0x4d; 32], "evidence")),
                _ => Some(header(LOG, "decisions")),
            }
        }
        Op::Witness(n) => {
            f.lines[2].push([&b"{}\n"[..], b"{\"a\":1}\n", b"not json\n", b"\n"][n].to_vec())
        }
    }
}
fn ops() -> impl Strategy<Value = Vec<Op>> {
    let (file, i, from) = (0..2usize, 0..8usize, 0..6usize);
    let one = prop_oneof![
        4 => (0..=EACH).prop_map(Op::First),
        2 => (file.clone(), i.clone()).prop_map(|(f, i)| Op::Drop(f, i)),
        1 => (file.clone(), i.clone()).prop_map(|(f, i)| Op::Double(f, i)),
        1 => (file.clone(), i.clone(), i.clone()).prop_map(|(f, i, j)| Op::Swap(f, i, j)),
        2 => (file.clone(), i.clone(), from.clone(), i.clone(), any::<bool>())
            .prop_map(|(file, i, from, line, replace)| Op::Take { file, i, from, line, replace }),
        1 => (file.clone(), from).prop_map(|(f, from)| Op::Other(f, from)),
        2 => (file.clone(), i, any::<usize>(), 0..8u8)
            .prop_map(|(file, i, at, bit)| Op::Flip { file, i, at, bit }),
        1 => (file, 1..40usize).prop_map(|(f, n)| Op::Cut(f, n)),
        1 => (0..4usize).prop_map(Op::Header),
        1 => (0..4usize).prop_map(Op::Witness),
    ];
    prop::collection::vec(one, 0..4)
}

/// The verdict on these files: read from a directory, and from the same bytes; the two must agree.
fn verdict(f: &Files) -> Result<String, String> {
    let d = scratch();
    for (i, name) in NAMES.iter().enumerate() {
        std::fs::write(d.join(SUB).join(name), f.bytes(i)).unwrap();
    }
    if let Some(h) = &f.header {
        std::fs::write(d.join(SUB).join("ledger.id"), h).unwrap();
    }
    let pk = &known().pubkey;
    let from_dir = verify_ledger(&d, SUB, Kind::is_evidence, pk).map_err(|e| e.to_string());
    let header = f.header.as_ref().map(String::as_bytes);
    let from_bytes = MemoryStore::from_ledger_bytes(&f.bytes(0), &f.bytes(1), &f.bytes(2), header)
        .map_err(|e| format!("{e:?}"))
        .and_then(|s| {
            entropa_nodecore::verify_store(&s, Kind::is_evidence, pk).map_err(|e| e.to_string())
        });
    assert_eq!(
        from_dir.as_ref().ok(),
        from_bytes.as_ref().ok(),
        "{from_dir:?} {from_bytes:?}"
    );
    std::fs::remove_dir_all(&d).unwrap();
    from_dir
}

/// Why files that were called OK are not what the key signed.
fn not_signed(f: &Files, said: &str) -> Option<String> {
    let k = known();
    let split = |i: usize| -> Vec<Vec<u8>> {
        f.bytes(i)
            .split_inclusive(|c| *c == b'\n')
            .map(|l| l.trim_ascii_end().to_vec())
            .collect()
    };
    let decode = |l: &[u8]| hex::decode(l).ok();
    // the ledgers of this key and this use
    let mine = &k.ledgers[..3];
    let ours = |file: usize| mine.iter().flat_map(move |l| &l.lines[file]);
    let signed: Vec<Vec<u8>> = ours(0)
        .map(|l| hex::decode(l.trim_ascii_end()).unwrap())
        .collect();
    let mut leaves = Vec::new();
    for (i, l) in split(0).iter().enumerate() {
        match decode(l) {
            Some(r) if signed.contains(&r) => leaves.push(leaf_hash(&r)),
            _ => {
                return Some(format!(
                    "record {i} was never signed by this key for this use"
                ))
            }
        }
    }
    let value = |l: &[u8]| serde_json::from_slice::<Value>(l).ok();
    let mut chain = Vec::new();
    let mut last = 0;
    for (i, l) in split(1).iter().enumerate() {
        let Some(v) = value(l).filter(|v| ours(1).any(|o| value(o).as_ref() == Some(v))) else {
            return Some(format!("checkpoint {i} was never signed by this key"));
        };
        last = size_of(l);
        if last > leaves.len()
            || root(&leaves[..last]).map(hex::encode).as_deref() != v["root"].as_str()
        {
            return Some(format!("checkpoint {i} is not over these records"));
        }
        if v.get("counter").is_some() {
            chain.push(v.clone());
        } else if !chain.is_empty() {
            return Some(format!("checkpoint {i} is older than the chain before it"));
        }
        if v.get("log_id").is_some() && f.header.as_deref() != Some(&header(LOG, "evidence")) {
            return Some(format!(
                "checkpoint {i} names another ledger than the header"
            ));
        }
    }
    let begins_one = |l: &Files| {
        let all: Vec<Value> = l.lines[1].iter().filter_map(|l| value(l)).collect();
        all.len() >= chain.len() && all[..chain.len()] == chain[..]
    };
    if !chain.is_empty() && !mine[1..].iter().any(begins_one) {
        return Some("the chain of checkpoints is not from its start, or has a gap".into());
    }
    if last != leaves.len() {
        return Some("records after the last checkpoint".into());
    }
    let want = format!("OK records={} checkpoints={}", leaves.len(), split(1).len());
    (said != want).then(|| format!("it said {said}, and it is {want}"))
}

#[test]
fn vp1_what_is_called_ok_is_what_the_key_signed() {
    let (ok, changed_ok, refused) = (Cell::new(0), Cell::new(0), Cell::new(0));
    let mut runner = TestRunner::new(Config {
        failure_persistence: None,
        ..Config::default()
    });
    let cases = runner.config().cases;
    runner
        .run(&(0..6usize, ops()), |(base, ops)| {
            let mut f = known().ledgers[base].clone();
            for op in &ops {
                apply(&mut f, op);
            }
            match verdict(&f) {
                Ok(said) => {
                    ok.set(ok.get() + 1);
                    changed_ok.set(changed_ok.get() + u32::from(f != known().ledgers[base]));
                    if let Some(why) = not_signed(&f, &said) {
                        return Err(TestCaseError::fail(why));
                    }
                }
                Err(_) => refused.set(refused.get() + 1),
            }
            Ok(())
        })
        .unwrap();
    println!(
        "{cases} cases: {} OK ({} of them changed), {} refused",
        ok.get(),
        changed_ok.get(),
        refused.get()
    );
    // the property says nothing if nothing is accepted, or only what was not touched
    assert!(changed_ok.get() * 20 >= cases && refused.get() * 4 >= cases);
}

#[test]
fn vp2_every_state_a_ledger_had_is_ok_and_only_with_its_own_key_and_use() {
    for (i, l) in known().ledgers.iter().enumerate() {
        for n in 0..=EACH {
            let f = l.first(n);
            let r = verdict(&f);
            if i < 3 || n == 0 {
                let want = format!("OK records={n} checkpoints={}", f.lines[1].len());
                assert_eq!(r, Ok(want), "ledger {i}, {n} records");
                assert_eq!(not_signed(&f, &r.unwrap()), None);
            } else {
                assert!(r.is_err(), "ledger {i}, {n} records: {r:?}");
            }
        }
    }
}
