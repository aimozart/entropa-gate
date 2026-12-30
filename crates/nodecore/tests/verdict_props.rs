//! The verdict on a ledger directory somebody else sends. Ledgers this key signed, one it signed for another use and one another key
//! signed are cut, mixed and damaged at random; whatever is still called OK must be what the key signed: every record one of its
//! records, every checkpoint one of its checkpoints over exactly these records, the last one over them all. The reader of a directory
//! and the reader of the same bytes must agree. PROPTEST_CASES sets the number of cases for a larger run.
//!
//! What the random changes of `vp1` reach: lines missing, doubled, moved, damaged, or taken from another of the known ledgers. They
//! never sign anything, so however many they are, no wrong line that is well signed comes out of them. Those are `vp3`: ledgers
//! signed here, right but for one thing, which must be refused for exactly that thing. A wrong value is not only one far from the
//! right one: every value that has near neighbours (one letter fewer or more, another case, one bit, one up or down, empty) is
//! tried with those too. `vp5` changes each value of a signed line to its neighbours and leaves the signature as it is.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, sign_v3, AnyCheckpoint, CheckpointV2};
use entropa_core::merkle::{leaf_hash, root, Hash};
use entropa_core::transparency_log::{encode_record, sign_checkpoint, Checkpoint};
use entropa_core::Probe;
use entropa_ledger::{encode_event, sign_event, Kind, LedgerStore, MemoryStore};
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
    verdict_and_reason(f).0
}
/// The same, and what the reader of the bytes said: a directory that does not open does not say why.
fn verdict_and_reason(f: &Files) -> (Result<String, String>, Result<String, String>) {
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
    (from_dir, from_bytes)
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

/// One thing wrong in a ledger that is signed right in every other way.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wrong {
    /// A record signed by another key, under this key's checkpoints.
    RecordKey,
    /// A record whose label is not its event's kind.
    RecordLabel,
    /// A record of another use, signed by this key.
    RecordKind,
    /// A record with no label; one whose event is not written as the node writes it; one with a byte too many.
    RecordNoLabel,
    RecordText,
    RecordBytes,
    /// The last record has no checkpoint; or the last record is gone and its checkpoint is not.
    NotCovered,
    RecordGone,
    /// Records, and no checkpoint at all.
    NoCheckpoint,
    /// A checkpoint signed by another key: one that names that key, or one that names this key; one this key signed that names the other.
    SignedByOther,
    SignedByOtherNamesThis,
    NamesOther,
    /// A checkpoint whose signature is this key's, for the same checkpoint with one value changed.
    SignatureFor(Part),
    /// A checkpoint over other records than these.
    OtherRoot,
    /// A checkpoint over fewer records than the one before.
    Older,
    /// A v2 or v3 checkpoint that skips a number, or that names another checkpoint as the one before.
    Counter,
    Link,
    /// A v1 checkpoint after a v2 or v3 one; a v2 one after a v3 one.
    BackToV1,
    BackToV2,
    /// A v3 checkpoint that names another ledger, or another role, than the v3 checkpoint before it.
    OtherLog,
    OtherRole,
    /// The header is missing, or names another ledger or role than every v3 checkpoint.
    NoHeader,
    HeaderLog,
    HeaderRole,
}
/// The neighbours of a text: one letter fewer at either end, one more, another case, one bit, nothing, and blanks.
fn near_texts(s: &str) -> Vec<String> {
    let bit = |at: usize, bit: u8| {
        let mut b = s.as_bytes().to_vec();
        if let Some(c) = b.get_mut(at) {
            *c ^= bit;
        }
        String::from_utf8(b).unwrap()
    };
    let (first, last) = (0, s.len().saturating_sub(1));
    let mut all = vec![
        s[..last].to_string(),
        s.get(1..).unwrap_or_default().to_string(),
        s[..s.len() / 2].to_string(),
        format!("{s}s"),
        format!("{s}0"),
        format!("{s} "),
        format!(" {s}"),
        format!("{s}{s}"),
        bit(first, 0x20),
        bit(last, 0x20),
        s.to_uppercase(),
        bit(first, 1),
        bit(last, 1),
        bit(s.len() / 2, 1),
        String::new(),
    ];
    all.retain(|t| t != s);
    all
}
/// The neighbours of a number: one up, one down, one bit low and high, nothing.
fn near_numbers(n: u64) -> Vec<u64> {
    let mut all = vec![n + 1, n.saturating_sub(1), n ^ 2, n ^ (1 << 32), 0];
    all.retain(|m| *m != n);
    all
}
/// The neighbours of a hash: one bit at the start, in the middle and at the end, and all zero.
fn near_hashes(h: Hash) -> Vec<Hash> {
    let bit = |at: usize, bit: u8| {
        let mut h = h;
        h[at] ^= bit;
        h
    };
    let mut all = vec![
        bit(0, 1),
        bit(0, 0x80),
        bit(15, 1),
        bit(31, 1),
        bit(31, 0x80),
        [0; 32],
    ];
    all.retain(|o| *o != h);
    all
}

/// How far a wrong value is from the right one: the far one, or the neighbour with this number.
#[derive(Clone, Copy, Debug, PartialEq)]
enum By {
    Far,
    Near(usize),
}
impl By {
    /// The far value, or the neighbour. None: there is no such neighbour.
    fn of<T>(self, far: T, near: impl FnOnce() -> Vec<T>) -> Option<T> {
        match self {
            By::Far => Some(far),
            By::Near(k) => near().into_iter().nth(k),
        }
    }
}
/// Which neighbours a shape is tried with.
#[derive(Clone, Copy)]
enum Neighbours {
    None,
    One(usize),
    All,
}
/// Only what a signer signs: a role that is not one has no signed bytes (see `vp5` for those).
fn near_roles(role: &str) -> Vec<String> {
    let mut all = near_texts(role);
    all.retain(|r| entropa_core::anchor::role_ok(r));
    all
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Part {
    Time,
    Size,
    Root,
    Counter,
    Link,
    Log,
    Role,
}
use Wrong::*;
const MATCH: &str = "a checkpoint does not match the records";
const SIGNATURE: &str = "checkpoint {i}: signature does not verify";
const HEADER: &str = "another ledger than the header";
/// Each with what the refusal must say, so that it is refused for this and not for something else.
const WRONG: [(Wrong, &str); 30] = [
    (RecordKey, "record {i}: signature does not verify"),
    (RecordLabel, "record {i}: not an accepted kind"),
    (RecordKind, "record {i}: not an accepted kind"),
    (RecordNoLabel, "record {i}: not an accepted kind"),
    (RecordText, "record {i}: the event does not decode"),
    (RecordBytes, "record {i}: undecodable"),
    (NotCovered, "last checkpoint does not cover every record"),
    (RecordGone, MATCH),
    (NoCheckpoint, "last checkpoint does not cover every record"),
    (SignedByOther, SIGNATURE),
    (SignedByOtherNamesThis, SIGNATURE),
    (NamesOther, SIGNATURE),
    (SignatureFor(Part::Time), SIGNATURE),
    (SignatureFor(Part::Size), SIGNATURE),
    (SignatureFor(Part::Root), SIGNATURE),
    (SignatureFor(Part::Counter), SIGNATURE),
    (SignatureFor(Part::Link), SIGNATURE),
    (SignatureFor(Part::Log), SIGNATURE),
    (SignatureFor(Part::Role), SIGNATURE),
    (OtherRoot, MATCH),
    (Older, MATCH),
    (Counter, MATCH),
    (Link, MATCH),
    (BackToV1, MATCH),
    (BackToV2, MATCH),
    (OtherLog, MATCH),
    (OtherRole, MATCH),
    (NoHeader, "without the ledger header"),
    (HeaderLog, HEADER),
    (HeaderRole, HEADER),
];

/// A ledger's checkpoints: the records each covers (the last at least one), and how many of them are v1 and v2 (the rest are v3).
#[derive(Clone, Debug)]
struct Shape {
    sizes: Vec<usize>,
    v1: usize,
    v2: usize,
}
impl Shape {
    fn version(&self, i: usize) -> u8 {
        match i {
            _ if i < self.v1 => 1,
            _ if i < self.v1 + self.v2 => 2,
            _ => 3,
        }
    }
    fn has_v3(&self) -> bool {
        self.sizes.len() > self.v1 + self.v2
    }
    /// Where `w` can be: a record for the first three, a checkpoint for the others.
    fn places(&self, w: Wrong) -> Vec<usize> {
        let n = self.sizes.len();
        let version = |i: usize| self.version(i);
        let after = |i: usize| i.checked_sub(1).map_or(0, version);
        let all = 0..n;
        match w {
            RecordKey | RecordLabel | RecordKind | RecordNoLabel | RecordText | RecordBytes => {
                (0..self.sizes[n - 1]).collect()
            }
            SignatureFor(Part::Counter | Part::Link) => all.filter(|i| version(*i) > 1).collect(),
            SignatureFor(Part::Log | Part::Role) => all.filter(|i| version(*i) == 3).collect(),
            SignedByOther | SignedByOtherNamesThis | NamesOther | SignatureFor(_) | OtherRoot => {
                all.collect()
            }
            // the last one still covers every record, so nothing else is wrong
            Older => all
                .filter(|i| *i > 0 && i + 1 < n && self.sizes[i - 1] > 0)
                .collect(),
            Counter | Link => all.filter(|i| version(*i) > 1).collect(),
            BackToV1 => all.filter(|i| after(*i) > 1).collect(),
            BackToV2 => all.filter(|i| after(*i) == 3).collect(),
            OtherLog | OtherRole => all.filter(|i| after(*i) == 3 && version(*i) == 3).collect(),
            NotCovered | RecordGone | NoCheckpoint => vec![0],
            NoHeader | HeaderLog | HeaderRole => (0..usize::from(self.has_v3())).collect(),
        }
    }
}

struct Signed {
    ours: Probe,
    other: Probe,
    /// Records as they are stored: right ones, and for each kind of wrong record one for each place.
    good: Vec<Vec<u8>>,
    bad: Vec<(Wrong, Vec<Vec<u8>>)>,
    /// The neighbours of those that have some, for each place.
    near: Vec<(Wrong, Vec<Vec<Vec<u8>>>)>,
}
const MOST: usize = 6;
fn signed() -> &'static Signed {
    static S: OnceLock<Signed> = OnceLock::new();
    S.get_or_init(|| {
        let key = |b: u8| Probe::from_signing_key_hex(&format!("{b:02x}").repeat(32)).unwrap();
        let (ours, other) = (key(4), key(5));
        let evidence = |i: usize| evidence_event(&format!(r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"six","run_id":"{i:064x}","ts":{}}}"#, 1_800_000_000 + i), &ours.pubkey_hex()).unwrap();
        let decision = |i: usize| decision_fields(&format!(r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"six","output":"o","run_id":"{i}","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":{}}}"#, 1_800_000_000 + i), &ours.pubkey_hex()).unwrap();
        let text = |by: &Probe, f: &entropa_ledger::EventFields| encode_event(&sign_event(by, f).unwrap()).unwrap();
        let record = |by: &Probe, f: &entropa_ledger::EventFields, label: &str| {
            encode_record(&text(by, f), Some(label)).unwrap()
        };
        let each = |make: &dyn Fn(usize) -> Vec<u8>| (0..=MOST).map(make).collect();
        let right = |i: usize| evidence(i).kind.as_str();
        let decided = decision(0).kind.as_str();
        let lists = |make: &dyn Fn(usize) -> Vec<Vec<u8>>| (0..=MOST).map(make).collect();
        // a label: the neighbours of the right one, and every other kind, the accepted ones among them
        let labels = |i: usize| {
            let mut all = near_texts(right(i));
            all.extend(Kind::ALL.iter().map(|k| k.as_str().to_string()));
            all.retain(|l| l != right(i));
            all.iter().map(|l| record(&ours, &evidence(i), l)).collect()
        };
        // an event of every other kind that is not accepted and can be written with these fields
        let kinds = |i: usize| {
            let mut f = decision(i);
            let others = Kind::ALL.iter().filter(|k| !k.is_evidence() && k.as_str() != decided);
            others
                .filter_map(|k| {
                    f.kind = *k;
                    let text = encode_event(&sign_event(&ours, &f).ok()?).ok()?;
                    Some(encode_record(&text, Some(k.as_str())).unwrap())
                })
                .collect()
        };
        // an event whose kind is a neighbour of a kind
        let kind_texts = |i: usize| {
            let (event, kind) = (text(&ours, &evidence(i)), right(i));
            let from = format!(r#""kind":"{kind}""#);
            assert_eq!(event.matches(&from).count(), 1);
            let to = |k: String| encode_record(&event.replace(&from, &format!(r#""kind":"{k}""#)), Some(&k));
            near_texts(kind).into_iter().map(|k| to(k).unwrap()).collect()
        };
        let bytes = |i: usize| {
            let r = record(&ours, &evidence(i), right(i));
            let with = |at: usize| {
                let mut r = r.clone();
                r[at] ^= 1;
                r
            };
            // one byte fewer; another format; another length
            vec![r[..r.len() - 1].to_vec(), with(0), with(4)]
        };
        Signed {
            near: vec![
                (RecordLabel, lists(&labels)),
                (RecordKind, lists(&kinds)),
                (RecordText, lists(&kind_texts)),
                (RecordBytes, lists(&bytes)),
            ],
            good: each(&|i| record(&ours, &evidence(i), right(i))),
            bad: vec![
                (RecordKey, each(&|i| record(&other, &evidence(i), right(i)))),
                (RecordLabel, each(&|i| record(&ours, &evidence(i), decided))),
                (RecordKind, each(&|i| record(&ours, &decision(i), decided))),
                (RecordNoLabel, each(&|i| encode_record(&text(&ours, &evidence(i)), None).unwrap())),
                (RecordText, each(&|i| encode_record(&format!("{} ", text(&ours, &evidence(i))), Some(right(i))).unwrap())),
                (RecordBytes, each(&|i| [record(&ours, &evidence(i), right(i)), vec![0]].concat())),
            ],
            ours,
            other,
        }
    })
}

/// The ledger of this shape, signed line by line, with `wrong` at its place.
fn make(shape: &Shape, wrong: Option<(Wrong, usize)>) -> Files {
    make_by(shape, wrong, By::Far, None).unwrap()
}
/// The same with the wrong value as near as `by` says (None: it has no such neighbour), and with `instead` in place of a record.
fn make_by(
    shape: &Shape,
    wrong: Option<(Wrong, usize)>,
    by_much: By,
    instead: Option<(usize, &Vec<u8>)>,
) -> Option<Files> {
    let s = signed();
    // only a wrong thing that reads `by_much` has neighbours; `used` says that this one did
    let used = Cell::new(by_much == By::Far);
    let here = |w: Wrong, i: usize| wrong == Some((w, i));
    let anywhere = |w: Wrong| wrong.is_some_and(|(x, _)| x == w);
    let n = shape.sizes[shape.sizes.len() - 1];
    let bad = wrong.and_then(|(w, at)| {
        s.bad
            .iter()
            .find(|(b, _)| *b == w)
            .map(|(_, r)| (at, &r[at]))
    });
    let bad = match (by_much, wrong) {
        (By::Near(k), Some((w, at))) if bad.is_some() => {
            used.set(true);
            Some((at, s.near.iter().find(|(b, _)| *b == w)?.1[at].get(k)?))
        }
        _ => bad,
    };
    let bad = instead.or(bad);
    let records: Vec<&Vec<u8>> = (0..n + usize::from(anywhere(NotCovered)))
        .map(|i| match bad {
            Some((at, bad)) if at == i => bad,
            _ => &s.good[i],
        })
        .collect();
    let leaves: Vec<Hash> = records.iter().map(|r| leaf_hash(r)).collect();
    let (mut counter, mut prev) = (0, [0u8; 32]);
    let mut lines = Vec::new();
    // of no record: the hash of nothing
    let root_of = |n: usize| root(&leaves[..n]).unwrap_or_else(|| leaf_hash(&[]));
    // the neighbours of a root: also the roots of one record fewer and one more
    let roots = |over: Hash, size: usize| {
        let mut all = near_hashes(over);
        all.extend(size.checked_sub(1).map(root_of));
        all.extend((size < leaves.len()).then(|| root_of(size + 1)));
        all.retain(|r| *r != over);
        all
    };
    // the neighbours of a link: also the checkpoint before the one before
    let mut before_prev = [0u8; 32];
    let links = |link: Hash, before: Hash| {
        let mut all = near_hashes(link);
        all.push(before);
        all.retain(|l| *l != link);
        all
    };
    // the wrong value if this is the place for it, else the right one
    macro_rules! wrong_or {
        ($here:expr, $right:expr, $far:expr, $near:expr) => {
            if $here {
                used.set(true);
                by_much.of($far, || $near)?
            } else {
                $right
            }
        };
    }
    for (i, size) in shape.sizes.iter().enumerate() {
        let before = if i == 0 { 0 } else { shape.sizes[i - 1] };
        let size = wrong_or!(here(Older, i), *size, before - 1, vec![0]);
        let over = root_of(size);
        let over = wrong_or!(
            here(OtherRoot, i),
            over,
            leaf_hash(b"other"),
            roots(over, size)
        );
        let ts = 1_800_000_100 + i as u64;
        let version = match wrong {
            Some((BackToV1, at)) if at == i => 1,
            Some((BackToV2, at)) if at == i => 2,
            _ => shape.version(i),
        };
        let by_other = here(SignedByOther, i) || here(SignedByOtherNamesThis, i);
        let by = if by_other { &s.other } else { &s.ours };
        let named = if here(SignedByOther, i) {
            &s.other
        } else {
            &s.ours
        }
        .pubkey_hex();
        let named = wrong_or!(
            here(NamesOther, i),
            named,
            s.other.pubkey_hex(),
            near_keys(&named)
        );
        let number = counter + 1;
        let number = wrong_or!(here(Counter, i), number, number + 1, near_numbers(number));
        let link = wrong_or!(here(Link, i), prev, [0x77; 32], links(prev, before_prev));
        let log = wrong_or!(here(OtherLog, i), LOG, [0x4d; 32], near_hashes(LOG));
        let role = "evidence".to_string();
        let role = wrong_or!(
            here(OtherRole, i),
            role,
            "decisions".into(),
            near_roles(&role)
        );
        // the signature is for these values: the line's own, but for the one that is to differ
        let part = |p: Part| here(SignatureFor(p), i);
        let sizes = || {
            near_numbers(size as u64)
                .iter()
                .map(|n| *n as usize)
                .collect()
        };
        let s_role = wrong_or!(
            part(Part::Role),
            role.clone(),
            "decisions".into(),
            near_roles(&role)
        );
        let s_number = wrong_or!(
            part(Part::Counter),
            number,
            number + 1,
            near_numbers(number)
        );
        let s_size = wrong_or!(part(Part::Size), size, size + 1, sizes());
        let s_ts = wrong_or!(part(Part::Time), ts, ts + 1, near_numbers(ts));
        let s_over = wrong_or!(part(Part::Root), over, [0x55; 32], roots(over, size));
        let s_link = wrong_or!(part(Part::Link), link, [0x55; 32], links(link, before_prev));
        let s_log = wrong_or!(part(Part::Log), log, [0x55; 32], near_hashes(log));
        let line = match version {
            1 => {
                let mut c: Checkpoint = sign_checkpoint(by, &s_over, s_size, s_ts).unwrap();
                (c.root, c.size, c.timestamp) = (over, size, ts);
                c.proposer_pubkey = named;
                serde_json::to_string(&c)
            }
            2 => {
                let mut c = sign_v2(by, s_number, &s_link, &s_over, s_size, s_ts).unwrap();
                (c.root, c.size, c.timestamp, c.counter, c.prev) = (over, size, ts, number, link);
                c.proposer_pubkey = named;
                (counter, before_prev, prev) = (number, prev, c.chain_digest());
                serde_json::to_string(&c)
            }
            _ => {
                let mut c = sign_v3(
                    by, &s_log, &s_role, s_number, &s_link, &s_over, s_size, s_ts,
                )
                .unwrap();
                (c.root, c.size, c.timestamp, c.counter, c.prev) = (over, size, ts, number, link);
                (c.log_id, c.role) = (log, role);
                c.proposer_pubkey = named;
                (counter, before_prev, prev) = (number, prev, c.chain_digest());
                serde_json::to_string(&c)
            }
        };
        lines.push(format!("{}\n", line.unwrap()).into_bytes());
    }
    if anywhere(NoCheckpoint) {
        lines.clear();
    }
    let kept = records.len() - usize::from(anywhere(RecordGone));
    let named = wrong_or!(anywhere(HeaderLog), LOG, [0x4d; 32], near_hashes(LOG));
    let role = "evidence".to_string();
    let role = wrong_or!(
        anywhere(HeaderRole),
        role,
        "decisions".into(),
        near_roles(&role)
    );
    let files = Files {
        lines: [
            records[..kept]
                .iter()
                .map(|r| format!("{}\n", hex::encode(r)).into_bytes())
                .collect(),
            lines,
            Vec::new(),
        ],
        header: (shape.has_v3() && !anywhere(NoHeader)).then(|| header(named, &role)),
    };
    used.get().then_some(files)
}
/// The neighbours of a key that are still written as a key is.
fn near_keys(key: &str) -> Vec<String> {
    let mut all = Vec::new();
    for at in [0, key.len() / 2, key.len() - 1] {
        let mut k = key.as_bytes().to_vec();
        k[at] = if k[at] == b'0' { b'1' } else { b'0' };
        all.push(String::from_utf8(k).unwrap());
    }
    all
}

/// Whether these files are refused by both readers, for this reason; what they said when not.
fn refused_for(f: &Files, why: &str) -> Result<(), String> {
    match verdict_and_reason(f) {
        (Err(_), Err(said)) if said.contains(why) => Ok(()),
        said => Err(format!("{said:?}")),
    }
}

#[test]
fn vp3_a_ledger_with_one_well_signed_thing_wrong_is_refused_for_that_thing() {
    let shape = (0..3usize, 0..4usize, 0..4usize)
        .prop_filter("no checkpoint", |(a, b, c)| a + b + c > 0)
        .prop_flat_map(|(v1, v2, v3)| {
            prop::collection::vec(1..=MOST, v1 + v2 + v3).prop_map(move |mut sizes| {
                sizes.sort_unstable();
                Shape { sizes, v1, v2 }
            })
        });
    let reached = std::cell::RefCell::new([0u32; WRONG.len()]);
    let near = std::cell::RefCell::new([0u32; WRONG.len()]);
    let check = |shape: &Shape, neighbours: Neighbours| -> Result<(), String> {
        let ok = format!(
            "OK records={} checkpoints={}",
            shape.sizes[shape.sizes.len() - 1],
            shape.sizes.len()
        );
        // control: with nothing wrong it is OK, so what is refused below is refused for the one thing
        let said = verdict(&make(shape, None));
        if said.as_ref() != Ok(&ok) {
            return Err(format!("nothing wrong: {said:?}"));
        }
        for (k, (wrong, why)) in WRONG.iter().enumerate() {
            for i in shape.places(*wrong) {
                let f = make(shape, Some((*wrong, i)));
                refused_for(&f, &why.replace("{i}", &i.to_string()))
                    .map_err(|said| format!("{wrong:?} at {i}: {said}"))?;
                reached.borrow_mut()[k] += 1;
                // and the neighbours of the right value
                let of_this = match neighbours {
                    Neighbours::None => 0..0,
                    Neighbours::One(n) => n % 23..n % 23 + 1,
                    Neighbours::All => 0..usize::MAX,
                };
                for n in of_this {
                    let Some(f) = make_by(shape, Some((*wrong, i)), By::Near(n), None) else {
                        break;
                    };
                    refused_for(&f, &why.replace("{i}", &i.to_string()))
                        .map_err(|said| format!("{wrong:?} at {i}, neighbour {n}: {said}"))?;
                    near.borrow_mut()[k] += 1;
                }
            }
        }
        Ok(())
    };
    // a shape with every kind of checkpoint and room for every wrong thing: none is left to chance
    let full = Shape {
        sizes: vec![1, 2, 3, 4, 4, 5, 6],
        v1: 2,
        v2: 2,
    };
    check(&full, Neighbours::None).unwrap();
    assert!(reached.borrow().iter().all(|n| *n > 0), "{reached:?}");
    // the neighbours, each at every place of a shorter one that still has all three kinds and two v3 ones
    let short = Shape {
        sizes: vec![1, 2, 3, 3],
        v1: 1,
        v2: 1,
    };
    check(&short, Neighbours::All).unwrap();
    // every wrong value that has neighbours was tried with them; the others are a thing that is there or not
    for ((wrong, _), n) in WRONG.iter().zip(near.borrow().iter()) {
        let there_or_not = matches!(
            wrong,
            RecordKey
                | RecordNoLabel
                | NotCovered
                | RecordGone
                | NoCheckpoint
                | SignedByOther
                | SignedByOtherNamesThis
                | BackToV1
                | BackToV2
                | NoHeader
        );
        assert_eq!(*n > 0, !there_or_not, "{wrong:?}: {n} neighbours");
    }
    // and these, whose fault is easily made up for by another one: a first checkpoint over no record, of each version; and a v1
    // checkpoint that is the last one, after a v2 one and with no v3 one anywhere
    for (sizes, v1, v2) in [
        (vec![0, 1, 2], 3, 0),
        (vec![0, 1, 2], 0, 3),
        (vec![0, 1, 2], 0, 0),
        (vec![1, 2], 0, 2),
    ] {
        check(&Shape { sizes, v1, v2 }, Neighbours::All).unwrap();
    }
    let config = Config::default();
    let mut runner = TestRunner::new(Config {
        failure_persistence: None,
        cases: config.cases.div_ceil(64),
        ..config
    });
    runner
        .run(&(shape, any::<usize>()), |(s, n)| {
            check(&s, Neighbours::One(n)).map_err(TestCaseError::fail)
        })
        .unwrap();
    println!(
        "{} shapes, each wrong thing at so many places: {:?}, with so many neighbours: {:?}",
        runner.config().cases + 6,
        reached.borrow(),
        near.borrow()
    );
}

/// A ledger is one text only: the same ledger written another way is refused too.
#[test]
fn vp4_a_right_ledger_written_in_another_text_is_refused() {
    type Edit = fn(&mut Files);
    let full = Shape {
        sizes: vec![1, 2, 3, 4, 4, 5, 6],
        v1: 2,
        v2: 2,
    };
    let right = make(&full, None);
    assert!(verdict(&right).is_ok());
    fn edit(line: &mut Vec<u8>, from: &str, to: &str) {
        let s = String::from_utf8(line.clone()).unwrap();
        assert!(s.contains(from), "{from} is not in {s:.80}");
        *line = s.replacen(from, to, 1).into_bytes();
    }
    fn head(f: &mut Files, from: &str, to: &str) {
        let mut h = f.header.take().unwrap().into_bytes();
        edit(&mut h, from, to);
        f.header = Some(String::from_utf8(h).unwrap());
    }
    fn change_line(line: &mut Vec<u8>, change: fn(&mut serde_json::Map<String, Value>)) {
        let mut v: Value = serde_json::from_slice(line).unwrap();
        change(v.as_object_mut().unwrap());
        *line = format!("{v}\n").into_bytes();
    }
    let cases: [(&str, &str, Edit); 27] = [
        ("a record in capitals", "lower-case hex", |f| {
            f.lines[0][2].make_ascii_uppercase()
        }),
        ("a record that is not hex", "not hex", |f| {
            f.lines[0][2][0] = b'g'
        }),
        ("an empty record line", "empty or too large", |f| {
            f.lines[0].insert(2, b"\n".to_vec())
        }),
        ("a record with a carriage return", "not hex", |f| {
            f.lines[0][2].insert(2, b'\r')
        }),
        ("a cut last record", "partial line", |f| {
            f.lines[0][5].truncate(9)
        }),
        ("a cut last checkpoint", "partial line", |f| {
            f.lines[1][6].truncate(9)
        }),
        (
            "an empty checkpoint line",
            "a checkpoint line is not valid",
            |f| f.lines[1].insert(2, b"\n".to_vec()),
        ),
        (
            "a checkpoint with another field, v1",
            "unexpected or missing fields",
            |f| edit(&mut f.lines[1][1], "{", r#"{"note":1,"#),
        ),
        (
            "a checkpoint with another field, v2",
            "unexpected or missing fields",
            |f| edit(&mut f.lines[1][3], "{", r#"{"note":1,"#),
        ),
        (
            "a checkpoint with another field, v3",
            "unexpected or missing fields",
            |f| edit(&mut f.lines[1][5], "{", r#"{"note":1,"#),
        ),
        (
            "a checkpoint with a size given twice, v1",
            "a checkpoint line is not valid",
            |f| edit(&mut f.lines[1][1], "{", r#"{"size":1,"#),
        ),
        (
            "a checkpoint with a size given twice, v2",
            "a checkpoint line is not valid",
            |f| edit(&mut f.lines[1][3], "{", r#"{"size":1,"#),
        ),
        (
            "a checkpoint with a size given twice, v3",
            "a checkpoint line is not valid",
            |f| edit(&mut f.lines[1][5], "{", r#"{"size":1,"#),
        ),
        (
            "a checkpoint without its time",
            "unexpected or missing fields",
            |f| change_line(&mut f.lines[1][3], |v| drop(v.remove("timestamp"))),
        ),
        (
            "a checkpoint with a size that is not whole",
            "not a whole number in range",
            |f| {
                change_line(&mut f.lines[1][3], |v| {
                    drop(v.insert("size".into(), 3.0.into()))
                })
            },
        ),
        (
            "a checkpoint with a time past 2^53 - 1",
            "not a whole number in range",
            |f| {
                change_line(&mut f.lines[1][3], |v| {
                    drop(v.insert("timestamp".into(), (1u64 << 53).into()))
                })
            },
        ),
        (
            "a checkpoint with its root in capitals",
            "not lower-case",
            |f| {
                change_line(&mut f.lines[1][3], |v| {
                    let root = v["root"].as_str().unwrap().to_uppercase();
                    v.insert("root".into(), root.into());
                })
            },
        ),
        (
            "a checkpoint line that is too long",
            "a line is too long",
            |f| {
                f.lines[1][3].splice(0..0, vec![b' '; 1 << 20]);
            },
        ),
        ("a record that is too large", "empty or too large", |f| {
            f.lines[0][2].splice(0..0, vec![b'0'; 1 << 18]);
        }),
        ("a witness line that is not JSON", "witness line", |f| {
            f.lines[2].push(b"no\n".to_vec())
        }),
        ("a header with another field", "header is not valid", |f| {
            head(f, "{", r#"{"note":1,"#)
        }),
        (
            "a header with a field given twice",
            "header is not valid",
            |f| head(f, "{", r#"{"format":3,"#),
        ),
        ("a header of another format", "header is not valid", |f| {
            head(f, ":3}", ":4}")
        }),
        (
            "a header with its format as text",
            "header is not valid",
            |f| head(f, ":3}", r#":"3"}"#),
        ),
        ("a header in capitals", "header is not valid", |f| {
            head(f, "3c3c", "3C3C")
        }),
        ("an empty header", "header is not valid", |f| {
            f.header = Some(String::new())
        }),
        (
            "a header that is not valid beside no v3 checkpoint",
            "header is not valid",
            |f| {
                *f = make(
                    &Shape {
                        sizes: vec![1, 2],
                        v1: 1,
                        v2: 1,
                    },
                    None,
                );
                f.header = Some("{}".into());
            },
        ),
    ];
    let mut wrong = Vec::new();
    for (what, why, change) in cases {
        let mut f = right.clone();
        change(&mut f);
        if let Err(said) = refused_for(&f, why) {
            wrong.push(format!("{what}: {said}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every value inside `v`, by its path.
fn values(v: &Value, path: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => m
            .iter()
            .for_each(|(k, v)| values(v, &format!("{path}/{k}"), out)),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(k, v)| values(v, &format!("{path}/{k}"), out)),
        _ => out.push(path.to_string()),
    }
}
/// The neighbours of a value, and the same value as another type.
fn near_values(v: &Value) -> Vec<Value> {
    let mut all: Vec<Value> = match v {
        Value::String(s) => near_texts(s).into_iter().map(Value::from).collect(),
        Value::Number(n) => {
            let n = n.as_u64().unwrap();
            let mut all: Vec<Value> = near_numbers(n).into_iter().map(Value::from).collect();
            all.extend([Value::from(n.to_string()), Value::from(n as f64)]);
            all
        }
        Value::Bool(b) => vec![Value::from(!b), Value::from(b.to_string())],
        _ => vec![Value::from(""), Value::from(0)],
    };
    if !v.is_null() {
        all.push(Value::Null);
    }
    all
}

/// Each value of a signed event, a checkpoint and the header changed to each of its neighbours, the signature left as it is. What
/// comes after the changed line is signed for it, so nothing else is wrong. Refused, whatever the reason: a changed value may be no
/// value at all, or only another text of the same one.
#[test]
fn vp5_a_value_changed_to_a_neighbour_is_refused() {
    let mut taken = Vec::new();
    let mut tried = [0u32; 3];
    let mut look = |kind: usize, what: String, f: &Files| {
        tried[kind] += 1;
        if let Ok(said) = verdict(f) {
            taken.push(format!("{what}: {said}"));
        }
    };
    for (v1, v2) in [(2, 0), (0, 2), (0, 0)] {
        let shape = Shape {
            sizes: vec![1, 2],
            v1,
            v2,
        };
        let right = make(&shape, None);
        assert!(verdict(&right).is_ok());
        let mut texts = vec![(1, String::from_utf8(right.lines[1][1].clone()).unwrap())];
        texts.extend(right.header.clone().map(|h| (2, h)));
        let (event, label) =
            entropa_core::transparency_log::decode_record(&signed().good[1]).unwrap();
        texts.push((0, event));
        for (kind, text) in texts {
            let line: Value = serde_json::from_str(&text).unwrap();
            let mut paths = Vec::new();
            values(&line, "", &mut paths);
            for path in paths {
                for to in near_values(line.pointer(&path).unwrap()) {
                    let mut changed = line.clone();
                    *changed.pointer_mut(&path).unwrap() = to.clone();
                    let what = format!("{path} of {kind} (v1 {v1}, v2 {v2}) as {to:.40}");
                    let mut f = right.clone();
                    match kind {
                        0 => {
                            // the label goes with the kind, so that a wrong kind is not refused for its label
                            let label = match (path.as_str(), to.as_str()) {
                                ("/kind", Some(kind)) => Some(kind),
                                _ => label.as_deref(),
                            };
                            let r = encode_record(&changed.to_string(), label).unwrap();
                            f = make_by(&shape, None, By::Far, Some((1, &r))).unwrap();
                        }
                        1 => f.lines[1][1] = format!("{changed}\n").into_bytes(),
                        _ => f.header = Some(changed.to_string()),
                    }
                    look(kind, what, &f);
                }
            }
            // control: written again with nothing changed, it is the same event
            if kind == 0 {
                assert_eq!(line.to_string(), text);
            }
        }
    }
    println!(
        "changed values: {} in events, {} in checkpoints, {} in headers",
        tried[0], tried[1], tried[2]
    );
    assert!(taken.is_empty(), "{taken:#?}");
    assert!(tried.iter().all(|n| *n > 20), "{tried:?}");
}

/// The key `known` signs its ledgers with.
fn ours() -> Probe {
    Probe::from_signing_key_hex(&"04".repeat(32)).unwrap()
}
fn line_of(json: serde_json::Result<String>) -> Vec<u8> {
    format!("{}\n", json.unwrap()).into_bytes()
}
/// The last checkpoint of `f`, a v2 one.
fn last_v2(f: &Files) -> CheckpointV2 {
    let store = MemoryStore::from_ledger_bytes(&f.bytes(0), &f.bytes(1), b"", None).unwrap();
    match store.any_checkpoints().last().cloned() {
        Some(AnyCheckpoint::V2(c)) => c,
        other => panic!("no v2 checkpoint: {other:?}"),
    }
}

#[test]
fn a_v3_checkpoint_after_a_v2_one_goes_on_with_its_chain_and_never_begins_a_new_one() {
    let mut f = known().ledgers[2].clone();
    assert!(verdict(&f).is_ok(), "control: v2, then v3");
    f.lines[1].pop();
    let last = last_v2(&f);
    let with = |counter, prev: &Hash| {
        let (root, size, time) = (&last.root, last.size, last.timestamp + 1);
        let cp = sign_v3(&ours(), &LOG, "evidence", counter, prev, root, size, time).unwrap();
        let mut g = f.clone();
        g.lines[1].push(line_of(serde_json::to_string(&cp)));
        // the store reads the chain; the verdict is of what the store read
        let head = g.header.as_ref().map(String::as_bytes);
        let store = MemoryStore::from_ledger_bytes(&g.bytes(0), &g.bytes(1), b"", head);
        (store.is_ok(), verdict(&g).is_ok())
    };
    let (next, link) = (last.counter + 1, last.chain_digest());
    let said = with(next, &link);
    assert_eq!(said, (true, true), "control: the next number and the link");
    for (what, counter, prev) in [
        ("begins at 1 with no link", 1, [0; 32]),
        ("begins at 1 with the link", 1, link),
        ("the next number with no link", next, [0; 32]),
    ] {
        assert_eq!(with(counter, &prev), (false, false), "{what}");
    }
}

#[test]
fn a_record_of_an_older_format_version_is_refused_under_a_right_checkpoint() {
    let base = &known().ledgers[1];
    let n = base.lines[0].len();
    let build = |version: u8| {
        let mut f = base.clone();
        let mut bytes = hex::decode(f.lines[0][n - 1].trim_ascii_end()).unwrap();
        assert_eq!(bytes[0], 2, "today's format version");
        bytes[0] = version;
        f.lines[0][n - 1] = format!("{}\n", hex::encode(&bytes)).into_bytes();
        f.lines[1].pop();
        let mut before = f.clone();
        before.lines[0].pop();
        let last = last_v2(&before);
        let leaves: Vec<Hash> = f.lines[0]
            .iter()
            .map(|l| leaf_hash(&hex::decode(l.trim_ascii_end()).unwrap()))
            .collect();
        let (root, link) = (root(&leaves).unwrap(), last.chain_digest());
        let cp = sign_v2(
            &ours(),
            last.counter + 1,
            &link,
            &root,
            n,
            last.timestamp + 1,
        )
        .unwrap();
        f.lines[1].push(line_of(serde_json::to_string(&cp)));
        verdict(&f)
    };
    assert!(build(2).is_ok(), "control: today's version");
    for version in [0, 1, 3] {
        assert!(build(version).is_err(), "version {version}");
    }
}

/// With a checkpoint after every record, the smaller sizes give away two records that changed places. Here only the last checkpoint
/// is left, so nothing but the order inside the tree does.
#[test]
fn two_records_that_changed_places_are_refused_by_the_last_checkpoint_alone() {
    let mut f = known().ledgers[0].clone();
    let last = f.lines[1].pop().unwrap();
    f.lines[1] = vec![last];
    assert!(
        verdict(&f).is_ok(),
        "control: one checkpoint over all records"
    );
    for a in 0..f.lines[0].len() - 1 {
        let mut g = f.clone();
        g.lines[0].swap(a, a + 1);
        assert_ne!(g.lines[0], f.lines[0], "two equal records");
        assert!(verdict(&g).is_err(), "records {a} and {}", a + 1);
    }
}

/// What docs/public/KNOWN-LIMITS.md says: only a v1 ledger verifies with a checkpoint less in the middle or with its last one twice,
/// and its OK line shows both counts.
#[test]
fn a_checkpoint_less_in_the_middle_or_one_twice_is_seen_in_the_counts_of_v1_and_refused_in_v2_and_v3(
) {
    for (i, f) in known().ledgers.iter().enumerate() {
        let (records, checkpoints) = (f.lines[0].len(), f.lines[1].len());
        let (mut less, mut twice) = (f.clone(), f.clone());
        less.lines[1].remove(checkpoints / 2);
        let last = f.lines[1].last().unwrap().clone();
        twice.lines[1].push(last);
        for (g, n) in [(less, checkpoints - 1), (twice, checkpoints + 1)] {
            let said = verdict(&g);
            if i == 0 {
                let counts = format!("OK records={records} checkpoints={n}");
                assert_eq!(said.unwrap(), counts);
            } else {
                assert!(said.is_err(), "ledger {i}, {n} checkpoints");
            }
        }
    }
}
