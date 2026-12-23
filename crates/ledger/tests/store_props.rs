//! A model-based property test of the file store's writer life cycle: random sequences of appends, checkpoints of any allowed size,
//! writer reopens, warm hand-overs, warm release and resume, read-only opens beside a writer, a second writer while one holds the lock,
//! and a last line cut off by a crash. After every step the store must agree with a plain model (the list of records and the size of
//! the last checkpoint). Seeded and deterministic; set STATE_CASES for more sequences. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::{Checkpoint, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore, WarmWriter};
use std::io::Write;
use std::path::{Path, PathBuf};

fn sequences() -> u64 {
    std::env::var("STATE_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64)
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn dir(seed: u64) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("store-props-{seed}-{}-{nanos}", std::process::id()))
}

fn record(rng: &mut Rng) -> Vec<u8> {
    let n = 1 + rng.below(40) as usize;
    (0..n).map(|_| rng.next() as u8).collect()
}

fn checkpoint(records: &[Vec<u8>], ts: u64) -> Checkpoint {
    let mut log = TransparencyLog::new();
    for r in records {
        log.append(r);
    }
    log.checkpoint(
        &Probe::from_signing_key_hex(&hex::encode([7u8; 32])).unwrap(),
        ts,
    )
}

#[allow(clippy::large_enum_variant)] // one value per test run
enum Writer {
    Cold(FileStore),
    Warm(WarmWriter, bool), // bool: the lock is held now (false after release)
}

/// The model: the records written, and the size of the last stored checkpoint.
struct Model {
    records: Vec<Vec<u8>>,
    checkpointed: usize,
}

fn agree(s: &FileStore, m: &Model, what: &str) {
    assert_eq!(s.len(), m.records.len(), "{what}: length");
    for (i, r) in m.records.iter().enumerate() {
        assert_eq!(
            s.record(i).as_deref(),
            Some(r.as_slice()),
            "{what}: record {i}"
        );
    }
    assert_eq!(s.record(m.records.len()), None, "{what}: one past the end");
    let cp = s.checkpoints().last().map_or(0, |c| c.size);
    assert_eq!(cp, m.checkpointed, "{what}: last checkpoint size");
}

fn cut_tail(d: &Path, rng: &mut Rng) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(d.join("records.log"))
        .unwrap();
    let n = 1 + rng.below(9) as usize;
    let junk: String = (0..n)
        .map(|_| char::from(b'a' + (rng.below(6) as u8)))
        .collect();
    f.write_all(junk.as_bytes()).unwrap();
    f.sync_all().unwrap();
}

fn run(seed: u64) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let d = dir(seed);
    let mut m = Model {
        records: vec![],
        checkpointed: 0,
    };
    let mut ts = 1_000u64;
    let mut w = Some(Writer::Cold(FileStore::open(&d).unwrap()));
    let steps = 20 + rng.below(40);
    for step in 0..steps {
        let op = rng.below(9);
        let what = format!("seed {seed} step {step} op {op}");
        match (op, w.take().unwrap()) {
            // append, on either writer
            (0..=2, Writer::Cold(mut s)) => {
                let r = record(&mut rng);
                assert_eq!(s.append(&r).unwrap(), m.records.len(), "{what}");
                m.records.push(r);
                w = Some(Writer::Cold(s));
            }
            (0..=2, Writer::Warm(mut ww, held)) => {
                if !held {
                    assert!(ww.resume().unwrap(), "{what}: resume sees our own files");
                }
                let r = record(&mut rng);
                assert_eq!(ww.append(&r).unwrap(), m.records.len(), "{what}");
                m.records.push(r);
                w = Some(Writer::Warm(ww, true));
            }
            // checkpoint: a cold writer takes any size from the last checkpoint up to every record; a warm writer only every record
            (3, Writer::Cold(mut s)) => {
                let k = m.checkpointed
                    + rng.below((m.records.len() - m.checkpointed + 1) as u64) as usize;
                ts += 1;
                s.put_checkpoint(&checkpoint(&m.records[..k], ts)).unwrap();
                m.checkpointed = k;
                // a checkpoint smaller than the last one is refused and changes nothing
                if k > 0 {
                    ts += 1;
                    assert!(
                        s.put_checkpoint(&checkpoint(&m.records[..k - 1], ts))
                            .is_err(),
                        "{what}: a smaller checkpoint was stored"
                    );
                }
                agree(&s, &m, &what);
                w = Some(Writer::Cold(s));
            }
            (3, Writer::Warm(mut ww, held)) => {
                if !held {
                    assert!(ww.resume().unwrap(), "{what}");
                }
                ts += 1;
                ww.put_checkpoint(&checkpoint(&m.records, ts)).unwrap();
                m.checkpointed = m.records.len();
                // a warm writer refuses a checkpoint that does not cover every record, and it changes nothing
                if m.checkpointed > 0 {
                    ts += 1;
                    assert!(
                        ww.put_checkpoint(&checkpoint(&m.records[..m.checkpointed - 1], ts))
                            .is_err(),
                        "{what}: a warm writer stored a smaller checkpoint"
                    );
                }
                w = Some(Writer::Warm(ww, true));
            }
            // reopen the writer from the files
            (4, old) => {
                drop(old);
                let s = FileStore::open(&d).unwrap();
                assert!(s.repairs().is_empty(), "{what}: nothing to repair");
                agree(&s, &m, &what);
                w = Some(Writer::Cold(s));
            }
            // hand a cold writer to a warm one: allowed only when the last checkpoint covers every record
            (5, Writer::Cold(s)) => {
                let covered = !m.records.is_empty() && m.checkpointed == m.records.len();
                let partial = m.checkpointed < m.records.len();
                if covered {
                    w = Some(Writer::Warm(s.into_warm().expect(&what), true));
                } else if partial {
                    assert!(
                        s.into_warm().is_err(),
                        "{what}: warm writer over an unchecked record"
                    );
                    w = Some(Writer::Cold(FileStore::open(&d).unwrap()));
                } else {
                    w = Some(Writer::Cold(s));
                }
            }
            (5, Writer::Warm(mut ww, held)) => {
                if held {
                    ww.release();
                }
                w = Some(Writer::Warm(ww, false));
            }
            // a read-only open beside the writer sees exactly the model and never takes the lock
            (6, cur) => {
                let ro = FileStore::open_read_only(&d).unwrap();
                agree(&ro, &m, &what);
                let mut ro = ro;
                assert!(ro.append(b"x").is_err(), "{what}: a read-only store wrote");
                w = Some(cur);
            }
            // a second writer is refused while the lock is held, and allowed (then closed) while a warm writer has released it
            (7, cur) => {
                let held = !matches!(cur, Writer::Warm(_, false));
                let second = FileStore::open(&d);
                if held {
                    assert!(second.is_err(), "{what}: two writers at once");
                } else {
                    let s2 = second.expect(&what);
                    agree(&s2, &m, &what);
                }
                w = Some(cur);
            }
            // a crash cuts a last line: read-only refuses it, the writer open saves it aside and drops it, records unchanged
            (_, old) => {
                drop(old);
                cut_tail(&d, &mut rng);
                assert!(
                    FileStore::open_read_only(&d).is_err(),
                    "{what}: read-only accepted a partial last line"
                );
                let s = FileStore::open(&d).unwrap();
                assert_eq!(s.repairs().len(), 1, "{what}: one repair");
                agree(&s, &m, &what);
                w = Some(Writer::Cold(s));
            }
        }
    }
    drop(w);
    let s = FileStore::open(&d).unwrap();
    agree(&s, &m, &format!("seed {seed} final"));
    drop(s);
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn sp1_the_file_store_agrees_with_the_model_over_random_writer_life_cycles() {
    for seed in 1..=sequences() {
        run(seed);
    }
}
