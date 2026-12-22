//! F6 replay: the token verify fuzz target's oracles (fuzz/fuzz_targets/verify_check.rs) over every seed, as a normal
//! test. Seeds: each seed token as is, reshaped (whitespace, a trailing newline, a byte order mark), truncated, doubled,
//! and with one byte changed across its whole length.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

include!("../fuzz/fuzz_targets/verify_check.rs");

#[test]
fn fv1_the_seed_tokens_verify_and_meet_the_oracles() {
    let w = world();
    for s in &w.seeds {
        assert!(verifies(w, s), "a seed token does not verify");
        check_verify(s);
    }
}

#[test]
fn fv2_reshaped_seed_tokens_meet_the_oracles() {
    let w = world();
    let mut broken = Vec::new();
    for (i, s) in w.seeds.iter().enumerate() {
        let text = String::from_utf8_lossy(s).to_string();
        let shapes: Vec<(&str, Vec<u8>)> = vec![
            (
                "space after commas",
                text.replace(",\"", ", \"").into_bytes(),
            ),
            ("leading space", format!(" {text}").into_bytes()),
            ("trailing newline", format!("{text}\n").into_bytes()),
            ("byte order mark", format!("\u{feff}{text}").into_bytes()),
            ("truncated", s[..s.len() / 2].to_vec()),
            ("doubled", [s.as_slice(), s.as_slice()].concat()),
            ("empty", Vec::new()),
        ];
        for (name, bytes) in shapes {
            if std::panic::catch_unwind(|| check_verify(&bytes)).is_err() {
                broken.push(format!("seed {i}: {name}"));
            }
        }
    }
    assert!(
        broken.is_empty(),
        "inputs that break the oracles: {broken:?}"
    );
}

#[test]
fn fv3_one_byte_changes_across_every_seed_token_meet_the_oracles() {
    let w = world();
    for (i, s) in w.seeds.iter().enumerate() {
        for step in 0..200usize {
            let pos = step * s.len() / 200;
            let input = [i as u8, (pos >> 8) as u8, pos as u8, (step as u8) | 1];
            // the target's own mapping picks position (pos * 131) % len; also change `pos` itself directly
            check_verify(&input);
            let mut bytes = s.clone();
            bytes[pos] ^= (step as u8) | 1;
            assert!(
                !verifies(w, &bytes),
                "seed {i} with byte {pos} changed verifies"
            );
        }
    }
}
