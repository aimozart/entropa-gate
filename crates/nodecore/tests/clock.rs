//! The event time is the time the caller states (`ts`); the ledger does not check it against its own clock and does not order by
//! it: the order is the ledger index. These tests pin that contract for times that go backwards, repeat, lie far in the future,
//! or sit at the ends of the range: every append is accepted, receipts count up by index, the ledger verifies, the stated time
//! is kept as given, and nothing panics. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::decode_record;
use entropa_core::Probe;
use entropa_ledger::{decode_event, FileStore, Kind, LedgerStore};
use entropa_nodecore::{append, append_v2, decision_fields, verify_ledger};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nodecore-clock-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 9u8).repeat(32)).unwrap()
}
fn req(n: usize, ts: u64) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-clock-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{ts}}}"#
    )
}

/// Append one decision per stated time, in this order; check the receipts, the verify and that each time is kept as given.
fn run(tag: &str, times: &[u64]) {
    let d = dir(tag);
    let p = probe();
    for (n, ts) in times.iter().enumerate() {
        let f = decision_fields(&req(n, *ts), &p.pubkey_hex())
            .unwrap_or_else(|e| panic!("{tag}: ts {ts} was refused: {e:?}"));
        let r = append(&d, "ledger", &p, &f)
            .unwrap_or_else(|e| panic!("{tag}: append of ts {ts} failed: {e:?}"));
        assert_eq!(r.index, n as u64, "{tag}: the order is the ledger index");
        assert_eq!(r.size, n as u64 + 1, "{tag}");
    }
    let v = verify_ledger(
        &d,
        "ledger",
        |k| k == Kind::PlatinumDecision,
        &p.pubkey_hex(),
    )
    .unwrap_or_else(|e| panic!("{tag}: the ledger does not verify: {e:?}"));
    assert!(
        v.starts_with(&format!("OK records={}", times.len())),
        "{tag}: {v}"
    );
    let store = FileStore::open(&d.join("ledger")).unwrap();
    for (i, ts) in times.iter().enumerate() {
        let (payload, _) = decode_record(&store.record(i).unwrap()).unwrap();
        let e = decode_event(&payload).unwrap();
        assert_eq!(
            e.fields.ts, *ts,
            "{tag}: record {i} does not keep its stated time as given"
        );
    }
}

const T: u64 = 1_800_000_000;

#[test]
fn t1_a_time_that_goes_back_by_one_second_or_a_day_is_recorded_as_given() {
    run("t1", &[T, T - 1, T - 86_400, T + 5]);
}

#[test]
fn t2_equal_times_are_recorded_and_ordered_by_index() {
    run("t2", &[T, T, T]);
}

#[test]
fn t3_a_far_future_time_does_not_hold_back_later_ordinary_times() {
    run("t3", &[T, 32_503_680_000, T + 1]);
}

/// The largest time a checkpoint may hold: the reader refuses checkpoint numbers above 2^53 - 1.
const MAX_TS: u64 = (1 << 53) - 1;

#[test]
fn t4_the_ends_of_the_range_are_recorded_without_a_panic() {
    run("t4", &[0, MAX_TS, 0, T]);
}

#[test]
fn t5_a_time_past_what_the_ledger_can_read_back_is_refused_and_the_ledger_stays_writable() {
    let d = dir("t5");
    let p = probe();
    let ok = |n: usize, ts: u64| {
        append(
            &d,
            "ledger",
            &p,
            &decision_fields(&req(n, ts), &p.pubkey_hex()).unwrap(),
        )
    };
    ok(0, T).unwrap();
    for (n, ts) in [(1, MAX_TS + 1), (2, u64::MAX)] {
        match decision_fields(&req(n, ts), &p.pubkey_hex()) {
            Err(_) => {}
            Ok(f) => {
                let r = append(&d, "ledger", &p, &f);
                assert!(
                    r.is_err(),
                    "ts {ts} was written although the ledger cannot read it back"
                );
            }
        }
    }
    let r = ok(3, T + 1).unwrap_or_else(|e| {
        panic!("one request with a time out of range left the ledger unwritable: {e:?}")
    });
    assert_eq!(r.index, 1, "only the in-range appends are in the ledger");
    let v = verify_ledger(
        &d,
        "ledger",
        |k| k == Kind::PlatinumDecision,
        &p.pubkey_hex(),
    )
    .unwrap_or_else(|e| panic!("the ledger does not verify: {e:?}"));
    assert!(v.starts_with("OK records=2"), "{v}");
}

#[test]
fn t6_a_time_that_is_given_but_is_not_a_whole_number_is_refused_not_replaced_by_the_clock() {
    let p = probe();
    let pk = p.pubkey_hex();
    let evid = |ts: &str| {
        format!(
            r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"detail-1","run_id":"0000000000000000000000000000000000000000000000000000000000000001","ts":{ts}}}"#
        )
    };
    let council = |ts: &str| {
        format!(
            r#"{{"label":"council_session","actor":"scheduler-agent","decision":"info","reason":"none","subject":"synthetic subject","session_id":"session-1","ts":{ts}}}"#
        )
    };
    // the same requests with a whole-number time are accepted, so a refusal below is about the time alone
    assert!(entropa_nodecore::evidence_event(&evid("1800000001"), &pk).is_ok());
    assert!(entropa_nodecore::council_event(&council("1800000002"), &pk).is_ok());
    for bad in [
        r#""1800000000""#,
        "-1",
        "1.5",
        "1e9",
        "null",
        "true",
        "[]",
        "{}",
    ] {
        let decision = req(0, 0).replace(r#""ts":0"#, &format!(r#""ts":{bad}"#));
        assert!(
            decision_fields(&decision, &pk).is_err(),
            "decision: ts {bad} was taken"
        );
        assert!(
            entropa_nodecore::evidence_event(&evid(bad), &pk).is_err(),
            "evidence: ts {bad} was taken"
        );
        assert!(
            entropa_nodecore::council_event(&council(bad), &pk).is_err(),
            "council: ts {bad} was taken"
        );
    }
}

#[test]
fn t7_a_checkpoint_time_that_goes_back_is_not_refused_by_a_reader() {
    use entropa_core::anchor::{sign_v2, AnyCheckpoint};
    let (d, p) = (dir("t7"), probe());
    let accept = |k| k == Kind::PlatinumDecision;
    let fields = |n, ts| decision_fields(&req(n, ts), &p.pubkey_hex()).unwrap();
    append_v2(&d, "ledger", &p, &fields(0, T)).unwrap();
    append_v2(&d, "ledger", &p, &fields(1, T - 60)).unwrap();
    let store = FileStore::open_read_only(&d.join("ledger")).unwrap();
    let times = |s: &FileStore| -> Vec<u64> {
        let of = |c: &AnyCheckpoint| match c {
            AnyCheckpoint::V2(c) => c.timestamp,
            _ => panic!("a version 2 checkpoint"),
        };
        s.any_checkpoints().iter().map(of).collect()
    };
    assert_eq!(times(&store), [T, T], "the writer keeps the later time");
    // the same checkpoint again, signed for an earlier time
    let Some(AnyCheckpoint::V2(last)) = store.any_checkpoints().pop() else {
        panic!("a version 2 checkpoint")
    };
    let back = sign_v2(
        &p,
        last.counter + 1,
        &last.chain_digest(),
        &last.root,
        2,
        T - 9,
    )
    .unwrap();
    drop(store);
    let mut store = FileStore::open(&d.join("ledger")).unwrap();
    store.put_checkpoint_v2(&back).unwrap();
    drop(store);
    let v = verify_ledger(&d, "ledger", accept, &p.pubkey_hex()).unwrap();
    assert!(v.starts_with("OK records=2 checkpoints=3"), "{v}");
    let store = FileStore::open_read_only(&d.join("ledger")).unwrap();
    assert_eq!(times(&store), [T, T, T - 9]);
}

#[test]
fn t8_the_same_decision_given_twice_with_one_time_stands_twice_byte_for_byte() {
    let (d, p) = (dir("t8"), probe());
    let fields = decision_fields(&req(0, T), &p.pubkey_hex()).unwrap();
    append_v2(&d, "ledger", &p, &fields).unwrap();
    append_v2(&d, "ledger", &p, &fields).unwrap();
    let store = FileStore::open_read_only(&d.join("ledger")).unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(store.record(0), store.record(1));
    let accept = |k| k == Kind::PlatinumDecision;
    let v = verify_ledger(&d, "ledger", accept, &p.pubkey_hex()).unwrap();
    assert!(v.starts_with("OK records=2 checkpoints=2"), "{v}");
}
