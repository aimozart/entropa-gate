//! `entropa-gate pack verify|install|list`: a pack directory is checked against the pinned public key before anything else;
//! install copies it into the node data directory only after that, never overwrites another pack of the same name and version,
//! and list re-verifies every installed copy. Exit codes: 0 ok, 1 refused (the closed code only), 2 usage. Fake program and model
//! bytes, a fixed test key; the gate never downloads.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_pack::WIRE_VERSION;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const SEED: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const OTHER_SEED: &str = "0909090909090909090909090909090909090909090909090909090909090909";
const PROGRAM: &[u8] = b"#fake detector program, never executed by these tests\n";
const MODEL: &[u8] = b"fake model bytes 0123456789";
const NOTICE: &[u8] = b"enc1: synthetic test component. Copyright the test authors. Apache-2.0.\n";

fn key() -> Probe {
    Probe::from_signing_key_hex(SEED).unwrap()
}
fn pubkey() -> String {
    key().pubkey_hex()
}
fn sha(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}
fn manifest(version: &str) -> Value {
    json!({
        "format": 1,
        "name": "e1-demo",
        "version": version,
        "wire": WIRE_VERSION,
        "hardware": "cpu",
        "program": { "file": "bin/detector", "sha256": sha(PROGRAM) },
        "components": [{
            "id": "enc1", "file": "models/enc1.bin", "sha256": sha(MODEL),
            "license": "Apache-2.0", "attribution": "NOTICES/enc1.txt", "attribution_sha256": sha(NOTICE)
        }],
        "chain": [{ "component": "enc1", "threshold_milli": 990, "unsure": [600, 990] }],
        "matrix": { "set_sha256": "aa".repeat(32), "result_sha256": "bb".repeat(32) }
    })
}
/// Write a signed pack directory; returns (dir, sha256 of the manifest bytes).
fn write_pack(dir: &Path, m: &Value, signer: &Probe) -> (String, String) {
    for (rel, bytes) in [
        ("bin/detector", PROGRAM),
        ("models/enc1.bin", MODEL),
        ("NOTICES/enc1.txt", NOTICE),
    ] {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
    }
    let bytes = serde_json::to_vec_pretty(m).unwrap();
    std::fs::write(dir.join("manifest.json"), &bytes).unwrap();
    std::fs::write(dir.join("manifest.sig"), signer.sign_hex(&bytes)).unwrap();
    (dir.to_str().unwrap().to_string(), sha(&bytes))
}

fn gate(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

struct T {
    _t: tempfile::TempDir,
    root: PathBuf,
}
fn t() -> T {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    T { _t: t, root }
}
impl T {
    fn p(&self, s: &str) -> String {
        self.root.join(s).to_str().unwrap().to_string()
    }
    fn pack(&self, name: &str, version: &str) -> (String, String) {
        write_pack(&self.root.join(name), &manifest(version), &key())
    }
}

// Runs off Unix: verify reads and checks a pack and writes nothing, so it works on every platform
#[test]
fn q1_verify_prints_ok_with_the_name_version_and_manifest_sha256() {
    let t = t();
    let (dir, msha) = t.pack("src", "1.0.0");
    let (code, out, err) = gate(&["pack", "verify", "--dir", &dir, "--key", &pubkey()]);
    assert_eq!(
        (code, out.trim(), err.as_str()),
        (0, format!("ok e1-demo 1.0.0 {msha}").as_str(), "")
    );
}

// Runs off Unix: verify reads and checks a pack and writes nothing, so it works on every platform
#[test]
fn q2_verify_refuses_a_changed_file_another_key_and_an_extra_file_with_the_code_only() {
    let t = t();
    let (dir, _) = t.pack("src", "1.0.0");
    let verify = |d: &str, k: &str| gate(&["pack", "verify", "--dir", d, "--key", k]);
    let other = Probe::from_signing_key_hex(OTHER_SEED)
        .unwrap()
        .pubkey_hex();
    let (code, out, err) = verify(&dir, &other);
    assert_eq!(
        (code, out.as_str(), err.trim()),
        (1, "", "refused: bad_signature")
    );
    std::fs::write(
        Path::new(&dir).join("models/enc1.bin"),
        b"swapped model bytes",
    )
    .unwrap();
    let (code, _, err) = verify(&dir, &pubkey());
    assert_eq!((code, err.trim()), (1, "refused: hash_mismatch"));
    std::fs::write(Path::new(&dir).join("models/enc1.bin"), MODEL).unwrap();
    std::fs::write(Path::new(&dir).join("notes.txt"), b"not listed").unwrap();
    let (code, _, err) = verify(&dir, &pubkey());
    assert_eq!((code, err.trim()), (1, "refused: extra_file"));
    // the error never names a path or echoes a file
    assert!(!err.contains("notes.txt") && !err.contains(&dir));
}

// Unix only: install makes private directories and files, which is refused off Unix
#[cfg(unix)]
#[test]
fn q3_install_copies_after_verify_is_idempotent_and_never_overwrites_another_pack() {
    let t = t();
    let (dir, msha) = t.pack("src", "1.0.0");
    let data = t.p("node");
    let install = |d: &str| {
        gate(&[
            "pack",
            "install",
            "--dir",
            d,
            "--key",
            &pubkey(),
            "--data",
            &data,
        ])
    };
    let (code, out, err) = install(&dir);
    assert_eq!(
        (code, out.trim(), err.as_str()),
        (0, format!("installed e1-demo 1.0.0 {msha}").as_str(), "")
    );
    assert!(Path::new(&data)
        .join("packs/e1-demo/1.0.0/manifest.json")
        .is_file());
    let (code, out, _) = install(&dir);
    assert_eq!((code, out.trim()), (0, "ok already installed"));
    // the same name and version with another manifest is refused, and the installed copy is unchanged
    let mut m = manifest("1.0.0");
    m["hardware"] = json!("cpu-avx2");
    let (other, _) = write_pack(&t.root.join("other"), &m, &key());
    let (code, out, err) = install(&other);
    assert_eq!(
        (code, out.as_str(), err.trim()),
        (1, "", "refused: version_conflict")
    );
    let installed =
        std::fs::read(Path::new(&data).join("packs/e1-demo/1.0.0/manifest.json")).unwrap();
    assert_eq!(sha(&installed), msha);
    // a pack that does not verify installs nothing
    let (bad, _) = write_pack(
        &t.root.join("bad"),
        &manifest("2.0.0"),
        &Probe::from_signing_key_hex(OTHER_SEED).unwrap(),
    );
    let (code, _, err) = install(&bad);
    assert_eq!((code, err.trim()), (1, "refused: bad_signature"));
    assert!(!Path::new(&data).join("packs/e1-demo/2.0.0").exists());
}

// Unix only: install makes private directories and files, which is refused off Unix
#[cfg(unix)]
#[test]
fn q4_list_reverifies_every_installed_copy_and_shows_a_file_swapped_after_install() {
    let t = t();
    let data = t.p("node");
    let list = || gate(&["pack", "list", "--data", &data, "--key", &pubkey()]);
    let (code, out, _) = list();
    assert_eq!((code, out.as_str()), (0, ""), "nothing installed: no lines");
    let (d1, s1) = t.pack("a", "1.0.0");
    let (d2, s2) = t.pack("b", "1.1.0");
    for d in [&d1, &d2] {
        assert_eq!(
            gate(&[
                "pack",
                "install",
                "--dir",
                d,
                "--key",
                &pubkey(),
                "--data",
                &data
            ])
            .0,
            0
        );
    }
    let (code, out, _) = list();
    assert_eq!(code, 0);
    assert_eq!(
        out,
        format!("e1-demo 1.0.0 {s1} ok\ne1-demo 1.1.0 {s2} ok\n")
    );
    let model = Path::new(&data).join("packs/e1-demo/1.1.0/models/enc1.bin");
    let mut perm = std::fs::metadata(&model).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    std::fs::set_permissions(&model, perm).unwrap();
    std::fs::write(&model, b"swapped after install").unwrap();
    let (code, out, _) = list();
    assert_eq!(code, 1, "a pack that no longer verifies makes list fail");
    assert_eq!(
        out,
        format!("e1-demo 1.0.0 {s1} ok\ne1-demo 1.1.0 - hash_mismatch\n")
    );
}

// Runs off Unix: every case is a usage error refused before any file is read
#[test]
fn q5_usage_errors_exit_2() {
    let k = pubkey();
    for args in [
        vec!["pack"],
        vec!["pack", "nonsense", "--dir", "x", "--key", &k],
        vec!["pack", "verify", "--dir", "x"],
        vec!["pack", "verify", "--key", &k],
        vec!["pack", "verify", "--dir", "x", "--key", &k, "extra"],
        vec!["pack", "verify", "--dir", "x", "--dir", "y", "--key", &k],
        vec!["pack", "install", "--dir", "x", "--key", &k],
        vec!["pack", "list", "--data", "x"],
        vec!["pack", "list", "--data", "x", "--key", &k, "--dir", "y"],
    ] {
        assert_eq!(gate(&args).0, 2, "{args:?}");
    }
}

// Runs off Unix: it checks that install refuses there and writes nothing
#[cfg(not(unix))]
#[test]
fn q6_off_unix_install_is_refused_and_writes_nothing() {
    let t = t();
    let (dir, _) = t.pack("src", "1.0.0");
    let data = t.p("node");
    let (code, _, err) = gate(&[
        "pack",
        "install",
        "--dir",
        &dir,
        "--key",
        &pubkey(),
        "--data",
        &data,
    ]);
    assert_eq!((code, err.trim()), (1, "refused: unsupported"));
    assert!(!Path::new(&data).join("packs").exists());
}

// Runs off Unix: a source scan
#[test]
fn q7_the_pack_command_has_no_network_code() {
    let src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pack_cmd.rs"))
            .expect("the pack command lives in src/pack_cmd.rs");
    for bad in [
        "TcpStream",
        "UdpSocket",
        "std::net",
        "http://",
        "https://",
        "reqwest",
        "ureq",
        "curl",
    ] {
        assert!(!src.contains(bad), "{bad}");
    }
}

// Unix only: install makes private directories and files, which is refused off Unix
#[cfg(unix)]
#[test]
fn q8_list_names_an_install_that_did_not_finish_and_fails() {
    let t = t();
    let data = t.p("node");
    let (d1, s1) = t.pack("a", "1.0.0");
    let install = gate(&[
        "pack",
        "install",
        "--dir",
        &d1,
        "--key",
        &pubkey(),
        "--data",
        &data,
    ]);
    assert_eq!(install.0, 0);
    std::fs::create_dir_all(Path::new(&data).join("packs/e1-demo/.incoming-1.0.0-1-2")).unwrap();
    let (code, out, _) = gate(&["pack", "list", "--data", &data, "--key", &pubkey()]);
    assert_eq!(code, 1);
    assert_eq!(
        out,
        format!("e1-demo .incoming-1.0.0-1-2 - incomplete_install\ne1-demo 1.0.0 {s1} ok\n")
    );
}
