//! The seeds of the fuzz target for the log export are what their names say, so a seed that goes stale fails here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_mcp::FileSource;

#[test]
fn every_seed_of_the_export_target_is_read_or_refused_as_named() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/export_file");
    let read = |name: &str| std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
    assert!(FileSource::from_json(&read("five-records")).is_ok());
    let refused = FileSource::from_json(&read("wrong-size")).unwrap_err();
    assert!(refused.contains("does not match"), "{refused}");
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 2);
}
