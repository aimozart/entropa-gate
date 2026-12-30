//! The anchor of a pre-registration lives in an evidence ledger, which is version 1 only: with a version 2 record in it nothing is
//! anchored and nothing counts as anchored. Synthetic data, test keys.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;

// Unix only: a key file by itself is refused off Unix
#[cfg(unix)]
#[test]
fn an_evidence_ledger_with_version_2_records_anchors_nothing() {
    use entropa_check::anchor::{check, record};
    use entropa_check::prereg::{make, Hashes};
    use std::os::unix::fs::PermissionsExt;
    let k = entropa_core::Probe::from_signing_key_hex(&"3f".repeat(32)).unwrap();
    let of_this_run = &entropa_core::Probe::spawn().pubkey_hex()[..16];
    let d =
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("version-2-{of_this_run}"));
    std::fs::create_dir_all(&d).unwrap();
    let key = d.join("platinum.key");
    std::fs::write(&key, format!("{}\n", "3f".repeat(32))).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let h = Hashes {
        set: "11".repeat(32),
        forecast: "22".repeat(32),
        runner: "33".repeat(32),
        target: "44".repeat(32),
    };
    let prereg = make("S1", &h, &key, &[]).unwrap();
    record(&d, &prereg).unwrap();
    assert!(check(&d, &prereg), "control");
    let names = v2::record(&k, &v2::names(&k, "decisions", None, false));
    entropa_nodecore::append_record_v2(&d, "evidence-ledger", &k, &names, v2::TS).unwrap();
    assert!(!check(&d, &prereg));
    assert!(record(&d, &make("S2", &h, &key, &[]).unwrap()).is_err());
}
