//! A statements file cut in the middle of a line (a crash or a full disk) does not swallow the next statement kept.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::{read_statements, write_back, WitnessReply};
use std::path::PathBuf;

#[test]
fn st1_a_statement_kept_after_a_cut_line_is_still_read() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("statement-tail-{}", std::process::id()));
    let ledger = dir.join("ledger");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&ledger).unwrap();
    // what a write stopped half way leaves: the start of a line, no newline
    std::fs::write(ledger.join("witness-statements.jsonl"), r#"{"size":1,"ro"#).unwrap();
    let statement = r#"{"size":2,"root":"ab","witness_pubkey":"cd"}"#;
    let reply = WitnessReply {
        base: "http://127.0.0.1:1".into(),
        pubkey: "cd".into(),
        size: 2,
        root: "ab".into(),
        statement: statement.into(),
    };
    assert_eq!(write_back(&ledger, &[reply]), [Ok(())]);
    let kept = read_statements(&dir, "ledger").unwrap().shown;
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0]["statement"], statement);
}
