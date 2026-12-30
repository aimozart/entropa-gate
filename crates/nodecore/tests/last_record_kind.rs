//! `append_of` and `append_v2_of` go on only with a ledger whose last record under a checkpoint is of a kind it may hold, also when a
//! writer of this process has the ledger open already. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_ledger::{EventFields, Kind};
use entropa_nodecore::{
    append, append_of, append_record_v2, append_v2, append_v2_of, decision_fields, evidence_event,
    NodeError, Receipt,
};
use std::path::{Path, PathBuf};

const SAYS: &str = "is not a record of this ledger";
type Plain = fn(
    &Path,
    &str,
    &dyn entropa_core::CheckpointSigner,
    &EventFields,
) -> Result<Receipt, NodeError>;
type Of = fn(
    &Path,
    &str,
    &dyn entropa_core::CheckpointSigner,
    &EventFields,
    fn(Kind) -> bool,
) -> Result<Receipt, NodeError>;
const BOTH: [(&str, Plain, Of); 2] = [("v1", append, append_of), ("v2", append_v2, append_v2_of)];

fn new_dir(tag: &str) -> PathBuf {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("kind-{tag}-{of_this_run}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn decision(k: &Probe) -> EventFields {
    decision_fields(r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":1800000001}"#, &k.pubkey_hex()).unwrap()
}
fn evidence(k: &Probe) -> EventFields {
    evidence_event(r#"{"kind":"evidence.change","label":"code_change","decision":"allow","reason":"within_limits","control":"hitrust_10_sdlc","total":1,"passed":1,"flagged":0,"detail":"synthetic","run_id":"r","ts":1800000002}"#, &k.pubkey_hex()).unwrap()
}
fn decisions(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
fn size(d: &Path) -> usize {
    std::fs::read_to_string(d.join("l/records.log"))
        .unwrap()
        .lines()
        .count()
}

#[test]
fn lk1_a_writer_that_is_open_already_is_asked_too() {
    let k = Probe::spawn();
    for (tag, plain, of) in BOTH {
        let d = new_dir(tag);
        of(&d, "l", &k, &decision(&k), decisions).expect("a new ledger");
        of(&d, "l", &k, &decision(&k), decisions).expect("its own kind");
        plain(&d, "l", &k, &evidence(&k)).unwrap();
        let e = of(&d, "l", &k, &decision(&k), decisions).unwrap_err();
        assert!(
            matches!(&e, NodeError::Verify(m) if m.contains(SAYS) && m.contains("evidence.change")),
            "{e}"
        );
        assert_eq!(size(&d), 3, "{tag}");
    }
}

#[test]
fn lk2_a_record_without_a_checkpoint_is_set_aside_as_before_whatever_it_is() {
    let k = Probe::spawn();
    let junk = encode_record("no event", Some("test")).unwrap();
    for (tag, _, of) in BOTH {
        let d = new_dir(tag);
        of(&d, "l", &k, &decision(&k), decisions).unwrap();
        let p = d.join("l/records.log");
        let own = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, format!("{own}{}\n", hex::encode(&junk))).unwrap();
        let r = of(&d, "l", &k, &decision(&k), decisions).unwrap();
        assert_eq!((r.size, r.set_aside.len()), (2, 1), "{tag}");
        if tag == "v1" {
            continue; // a v2 checkpoint ends a v1 ledger for this writer
        }
        // under a checkpoint it is the last record
        append_record_v2(&d, "l", &k, &junk, 1_800_000_009).unwrap();
        let e = of(&d, "l", &k, &decision(&k), decisions)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(SAYS) && e.contains("no event that can be read"),
            "{e}"
        );
    }
}
