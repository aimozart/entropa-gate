//! F1 replay: the bundle fuzz target's oracles (fuzz/fuzz_targets/bundle_check.rs) over every seed, as a normal test, so
//! the seeds run in every workspace test without libFuzzer. Seeds: the browser corpus, the explorer's golden bundle, a
//! generated bundle with records taken off the end (1, 5, all), and one-byte changes across a generated bundle.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]
mod common;
use common::*;

include!("../fuzz/fuzz_targets/bundle_check.rs");

#[test]
fn fr1_every_browser_corpus_case_meets_the_oracles() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/bundle_corpus");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json")
            && p.file_name().is_some_and(|f| f != "manifest.json")
        {
            if let Ok(text) = String::from_utf8(std::fs::read(&p).unwrap()) {
                check_bundle(&text);
            }
            n += 1;
        }
    }
    assert!(n >= 30, "only {n} corpus files");
}

#[test]
fn fr2_the_golden_bundle_and_its_truncations_meet_the_oracles() {
    let golden = include_str!("../../explorer/tests/golden/bundle_seed1_n5.json");
    check_bundle(golden);
    let (_, _, _, generated) = run_mem(31, 6);
    for text in [golden, generated.as_str()] {
        for k in [1, 5, usize::MAX] {
            check_bundle(&without_last(text, k).unwrap());
        }
    }
}

#[test]
fn fr3_one_byte_changes_across_a_bundle_meet_the_oracles() {
    let (_, _, _, bundle) = run_mem(31, 4);
    let b = bundle.as_bytes();
    for i in 0..300usize {
        let mut bytes = b.to_vec();
        let pos = i.wrapping_mul(7919) % bytes.len();
        bytes[pos] ^= (i as u8) | 1;
        if let Ok(text) = String::from_utf8(bytes) {
            check_bundle(&text);
        }
    }
}
