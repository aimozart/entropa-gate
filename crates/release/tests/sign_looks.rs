//! `entropa-release sign` signs no manifest that says something else than the folder: a version that is not the one in the folder's
//! VERSION file, or an SBOM that is none. Test keys and synthetic files only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(not(unix), allow(dead_code))]
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_entropa-release"))
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    (o.status.code().unwrap(), err)
}
fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}
struct Release {
    root: PathBuf,
    n: u32,
}
impl Release {
    fn new(tag: &str) -> Release {
        let of_this_run = &entropa_core::Probe::spawn().pubkey_hex()[..16];
        let root =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("looks-{tag}-{of_this_run}"));
        std::fs::create_dir_all(root.join("release")).unwrap();
        std::fs::write(root.join("release/tool"), "synthetic").unwrap();
        assert_eq!(run(&["keygen", "--out", s(&root.join("key"))]).0, 0);
        let lock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
        let sbom = root.join("sbom.json");
        let of = ["--product", "tool", "--version", "1.0.0"];
        let args = [
            "sbom",
            "--lock",
            s(&lock),
            of[0],
            of[1],
            of[2],
            of[3],
            "--out",
            s(&sbom),
        ];
        assert_eq!(run(&args).0, 0);
        Release { root, n: 0 }
    }
    /// Signs as version 1.0.0; the exit code, stderr, and whether a manifest was written.
    fn sign(&mut self) -> (i32, String, bool) {
        self.n += 1;
        let at = |n: &str| self.root.join(n);
        let out = at(&format!("manifest-{}", self.n));
        let (code, err) = run(&[
            "sign",
            "--dir",
            s(&at("release")),
            "--product",
            "tool",
            "--version",
            "1.0.0",
            "--sbom",
            s(&at("sbom.json")),
            "--key",
            s(&at("key")),
            "--out",
            s(&out),
        ]);
        (code, err, out.exists())
    }
}

// Unix only: makes and loads a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sl1_the_version_signed_is_the_one_in_the_folder() {
    let mut r = Release::new("version");
    assert_eq!(
        r.sign(),
        (0, String::new(), true),
        "no VERSION file: as before"
    );
    let file = r.root.join("release/VERSION");
    for right in ["1.0.0\n", "1.0.0"] {
        std::fs::write(&file, right).unwrap();
        assert_eq!(r.sign(), (0, String::new(), true), "{right:?}");
    }
    for wrong in [
        "1.0.1\n",
        "9.9.9\n",
        "",
        "1.0.0-rc.1\n",
        "1.0.0\n2.0.0\n",
        "v1.0.0\n",
    ] {
        std::fs::write(&file, wrong).unwrap();
        let (code, err, there) = r.sign();
        assert_eq!((code, there), (1, false), "{wrong:?}");
        assert!(err.contains("VERSION"), "{wrong:?}: {err}");
    }
}

// Unix only: makes and loads a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sl2_an_sbom_that_is_none_is_not_signed() {
    let mut r = Release::new("sbom");
    let file = r.root.join("sbom.json");
    let right = std::fs::read_to_string(&file).unwrap();
    for wrong in [
        "",
        "any text",
        "{}",
        "[]",
        "\"CycloneDX\"",
        r#"{"bomFormat":"SPDX"}"#,
        r#"{"bomFormat":["CycloneDX"]}"#,
        r#"{"name":"CycloneDX"}"#,
        r#"{"bomFormat":"CycloneDX""#,
    ] {
        std::fs::write(&file, wrong).unwrap();
        let (code, err, there) = r.sign();
        assert_eq!((code, there), (1, false), "{wrong}");
        assert!(err.contains("CycloneDX"), "{wrong}: {err}");
    }
    std::fs::write(&file, right).unwrap();
    assert_eq!(r.sign(), (0, String::new(), true), "control");
}
