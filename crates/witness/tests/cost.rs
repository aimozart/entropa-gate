//! Measurement, not a check: the time one cosign request costs when it is signed and when it is an identical replay
//! answered from memory. Run with `cargo test --release -p entropa-witness --test cost -- --ignored --nocapture`.
//! All data is synthetic; the state store is in memory, so storage time is not included.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]
mod common;
use common::*;
use std::time::Instant;

fn median_ms(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn cost_of_a_signed_request_and_of_a_replay() {
    let log = log_with(8);
    let (w, _) = witness(&log, true);
    let n = 200;
    // a signed answer each time: a new checkpoint (new timestamp) of the stored tree verifies, signs and checks the signature
    let bodies: Vec<String> = (0..=n)
        .map(|i| body(&log.log_id(), &log.checkpoint(8, TS + i as u64), &[]))
        .collect();
    w.cosign(&bodies[0], NOW).unwrap();
    let mut signed = Vec::new();
    for b in &bodies[1..] {
        let t = Instant::now();
        w.cosign(b, NOW).unwrap();
        signed.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    // an identical replay: verifies the checkpoint signature, answers from memory
    let last = &bodies[n];
    let mut replay = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        w.cosign(last, NOW).unwrap();
        replay.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let (s, r) = (median_ms(signed), median_ms(replay));
    println!(
        "witness cost per request (median of {n}): signed {s:.3} ms, identical replay {r:.3} ms; one core: about {:.0} signed or {:.0} replayed requests per second",
        1000.0 / s,
        1000.0 / r
    );
}
