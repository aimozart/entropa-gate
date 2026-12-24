//! The bundle is built from ONE read of the ledger: `read_ledger` reads each file once, `render` verifies those bytes and
//! builds every page and the optional `ledger.tar` from the same bytes (a pure function, no file access), and `generate`
//! writes what `render` returns. A ustar entry over 8 GiB - 1 bytes is refused with a closed error, never written with an
//! overflowing size field. Expected values: the system `tar` extracts the archive; the ledger is made with the node's own
//! append. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_mockview::{
    generate, read_ledger, render, ustar_header, Config, LedgerBytes, ViewError, LABEL,
};
use std::path::{Path, PathBuf};

const SEED_BYTE: u8 = 11;
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mvonce-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn mock(tag: &str, n: u32) -> (PathBuf, String) {
    let d = scratch(tag);
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    let p = Probe::from_signing_key_hex(&format!("{SEED_BYTE:02x}").repeat(32)).unwrap();
    let pk = p.pubkey_hex();
    for i in 0..n {
        let req = format!(
            r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"d{i}","run_id":"{i:064x}","ts":{}}}"#,
            1_800_000_000 + i
        );
        let f = entropa_nodecore::evidence_event(&req, &pk).unwrap();
        entropa_nodecore::append(&d, "evidence-ledger", &p, &f).unwrap();
    }
    std::fs::write(
        d.join("MOCK-DATA.txt"),
        format!("{LABEL}\nsynthetic traffic; throwaway key; not production\n"),
    )
    .unwrap();
    (d, pk)
}
/// the test's own read of the directory (not the crate's)
fn own_bytes(d: &Path) -> LedgerBytes {
    let r = |f: &str| std::fs::read(d.join(f)).unwrap_or_default();
    LedgerBytes {
        marker: r("MOCK-DATA.txt"),
        records: r("evidence-ledger/records.log"),
        checkpoints: r("evidence-ledger/checkpoints.log"),
        witnesses: r("evidence-ledger/witnesses.log"),
    }
}
fn with_tar() -> Config {
    Config {
        include_ledger: true,
        ..Config::default()
    }
}
fn file<'a>(files: &'a [(String, Vec<u8>)], name: &str) -> &'a [u8] {
    &files
        .iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no {name} in the bundle"))
        .1
}
fn untar(tar: &[u8], tag: &str) -> PathBuf {
    let x = scratch(tag);
    let t = x.join("a.tar");
    std::fs::write(&t, tar).unwrap();
    let o = std::process::Command::new("tar")
        .arg("-xf")
        .arg(&t)
        .arg("-C")
        .arg(&x)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    x
}

#[test]
fn o1_the_tar_and_the_pages_come_from_the_bytes_given_even_when_the_directory_changes_after() {
    let (d, pk) = mock("o1", 12);
    let bytes = own_bytes(&d);
    // the directory changes after the read: a record line is added that no checkpoint covers
    let mut more = bytes.records.clone();
    more.extend_from_slice(b"00\n");
    std::fs::write(d.join("evidence-ledger/records.log"), more).unwrap();
    let (files, report) = render(&bytes, &pk, &with_tar()).unwrap();
    assert_eq!(report.records, 12);
    let x = untar(file(&files, "ledger.tar"), "o1-x");
    assert_eq!(
        std::fs::read(x.join("MOCK-DATA.txt")).unwrap(),
        bytes.marker
    );
    assert_eq!(
        std::fs::read(x.join("evidence-ledger/records.log")).unwrap(),
        bytes.records
    );
    assert_eq!(
        std::fs::read(x.join("evidence-ledger/checkpoints.log")).unwrap(),
        bytes.checkpoints
    );
    let meta: serde_json::Value = serde_json::from_slice(file(&files, "data/meta.json")).unwrap();
    assert_eq!(meta["records"], 12);
}

#[test]
fn o2_bytes_that_do_not_verify_or_lack_the_marker_are_refused() {
    let (d, pk) = mock("o2", 5);
    let good = own_bytes(&d);
    let mut b = good.clone();
    b.records[60] = if b.records[60] == b'0' { b'1' } else { b'0' };
    assert!(matches!(
        render(&b, &pk, &with_tar()),
        Err(ViewError::NotVerified(_))
    ));
    let mut b = good.clone();
    b.checkpoints[60] = if b.checkpoints[60] == b'0' {
        b'1'
    } else {
        b'0'
    };
    assert!(matches!(
        render(&b, &pk, &with_tar()),
        Err(ViewError::NotVerified(_))
    ));
    let other = Probe::from_signing_key_hex(&"06".repeat(32))
        .unwrap()
        .pubkey_hex();
    assert!(matches!(
        render(&good, &other, &with_tar()),
        Err(ViewError::NotVerified(_))
    ));
    let mut b = good.clone();
    b.marker = b"real data\n".to_vec();
    assert!(matches!(
        render(&b, &pk, &with_tar()),
        Err(ViewError::NoMockMarker(_))
    ));
    let empty = LedgerBytes {
        marker: format!("{LABEL}\n").into_bytes(),
        ..LedgerBytes::default()
    };
    assert_eq!(
        render(&empty, &pk, &with_tar()).unwrap_err(),
        ViewError::Empty
    );
}

#[test]
fn o3_generate_writes_exactly_what_render_returns_for_one_read() {
    let (d, pk) = mock("o3", 7);
    let out = scratch("o3-out");
    let report = generate(&d, &pk, &out, &with_tar()).unwrap();
    let bytes = read_ledger(&d).unwrap();
    assert_eq!(bytes, own_bytes(&d));
    let (files, r) = render(&bytes, &pk, &with_tar()).unwrap();
    assert_eq!(r, report);
    for (name, b) in &files {
        assert_eq!(&std::fs::read(out.join(name)).unwrap(), b, "{name}");
    }
}

#[test]
fn o4_a_ustar_entry_holds_at_most_8_gib_minus_one_bytes() {
    let max = (1u64 << 33) - 1;
    let h = ustar_header("evidence-ledger/records.log", max).unwrap();
    assert_eq!(&h[124..136], b"77777777777\0");
    assert_eq!(
        &h[136..148],
        b"00000000000\0",
        "the size spilled into the time field"
    );
    for size in [max + 1, max * 2, u64::MAX] {
        assert!(
            matches!(
                ustar_header("evidence-ledger/records.log", size),
                Err(ViewError::TooLarge(_))
            ),
            "size {size}"
        );
    }
    assert!(ustar_header(&"a".repeat(101), 1).is_err());
    assert!(ustar_header(&"a".repeat(100), 1).is_ok());
}
