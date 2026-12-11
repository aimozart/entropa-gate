//! A test that needs something to FAIL must make it fail the same way on every platform. A path under a Unix special directory
//! (/proc, /sys, /dev) fails on Linux only: on Windows "/proc/x" is an ordinary path on the current drive and can be created, so a
//! "failing" ledger there works and the test's premise is false (seen on the Windows job, run 48541058063: the failing-sink class of
//! at2b_battery accepted 300 of 300 because its ledger directory was created). Source scan of this crate's tests; runs everywhere.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::Path;

#[test]
fn f1_no_test_relies_on_a_unix_special_directory_to_make_something_fail() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let me = Path::new(file!()).file_name().unwrap();
    let mut bad = vec![];
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|x| x != "rs") || p.file_name() == Some(me) {
            continue;
        }
        for (i, l) in std::fs::read_to_string(&p).unwrap().lines().enumerate() {
            let code = l.split("//").next().unwrap_or("");
            if ["\"/proc/", "\"/sys/", "\"/dev/"]
                .iter()
                .any(|s| code.contains(s))
            {
                bad.push(format!(
                    "{}:{}: {}",
                    p.file_name().unwrap().to_string_lossy(),
                    i + 1,
                    l.trim()
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "paths that fail on Linux only:\n{}",
        bad.join("\n")
    );
}
