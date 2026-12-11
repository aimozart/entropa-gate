//! An append must cost about the same however long the ledger already is. Measured in one process: the time of the last window
//! of appends against the first window (a ratio, so the speed of the machine cancels out). Today every append re-reads and
//! re-hashes the whole ledger, so the cost grows with its length and this fails. APPEND_COST_N sets the number of appends
//! (default 600; windows of 100). Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_nodecore::{append, decision_fields};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU32 = AtomicU32::new(0);

#[test]
fn a1_the_last_appends_of_a_long_ledger_cost_no_more_than_twice_the_first() {
    let n: usize = std::env::var("APPEND_COST_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    let w = 100;
    assert!(n >= 3 * w, "APPEND_COST_N must be at least {}", 3 * w);
    let k = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nodecore-append-cost-{}-{k}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = Probe::from_signing_key_hex(&format!("{:02x}", 14u8).repeat(32)).unwrap();
    let pk = p.pubkey_hex();
    let mut times = Vec::with_capacity(n);
    for i in 0..n {
        let req = format!(
            r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {i}","output":"SELECT {i}","run_id":"run-cost-{i}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{i},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
            1_800_000_000 + i
        );
        let f = decision_fields(&req, &pk).unwrap();
        let t = Instant::now();
        append(&d, "ledger", &p, &f).unwrap();
        times.push(t.elapsed());
    }
    let first: Duration = times[..w].iter().sum();
    let last: Duration = times[n - w..].iter().sum();
    let ratio = last.as_secs_f64() / first.as_secs_f64();
    let size: u64 = ["records.log", "checkpoints.log"]
        .iter()
        .map(|f| std::fs::metadata(d.join("ledger").join(f)).map_or(0, |m| m.len()))
        .sum();
    assert!(
        ratio <= 2.0,
        "the last {w} appends took {last:?}, the first {w} took {first:?}: {ratio:.1} times as long (ledger of {n} records, {size} bytes)"
    );
}
