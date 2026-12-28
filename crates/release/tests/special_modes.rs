//! The manifest covers names and bytes, not file modes; a set-user-id or set-group-id artifact is refused outright.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Unix only: these are Unix permission bits
#[cfg(unix)]
#[test]
fn sm1_sign_and_verify_refuse_a_setuid_or_setgid_artifact() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    let root = std::env::temp_dir().join(format!("sm1-{}", std::process::id()));
    let rel = root.join("release");
    std::fs::create_dir_all(&rel).unwrap();
    let tool = rel.join("tool-linux-x86_64");
    std::fs::write(&tool, b"synthetic binary").unwrap();
    let key = root.join("signing.key");
    let sbom = root.join("sbom.json");
    let lock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_entropa-release"))
            .args(args)
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let s = |p: &Path| p.to_str().unwrap().to_string();
    let (code, out, err) = run(&["keygen", "--out", &s(&key)]);
    assert_eq!(code, 0, "{err}");
    let pubkey = out
        .lines()
        .find_map(|l| l.strip_prefix("public key: "))
        .unwrap()
        .trim()
        .to_string();
    let base = ["--product", "tool", "--version", "1.0.0"];
    let mut args = vec!["sbom", "--lock"];
    let (lock, sbom_s, rel_s, key_s) = (s(&lock), s(&sbom), s(&rel), s(&key));
    args.push(&lock);
    args.extend(base);
    args.extend(["--out", &sbom_s]);
    let (code, _, err) = run(&args);
    assert_eq!(code, 0, "{err}");
    let sign = |out: &str| {
        let mut args = vec!["sign", "--dir", &rel_s];
        args.extend(base);
        args.extend(["--sbom", &sbom_s, "--key", &key_s, "--out", out]);
        run(&args)
    };
    let manifest = s(&root.join("manifest.json"));
    let (code, _, err) = sign(&manifest);
    assert_eq!(code, 0, "{err}");
    let verify = || {
        run(&[
            "verify",
            "--dir",
            &rel_s,
            "--manifest",
            &manifest,
            "--pubkey",
            &pubkey,
        ])
    };
    let mode =
        |m: u32| std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o755);
    assert_eq!(verify().0, 0, "control: an executable artifact verifies");

    for (n, bits) in [0o4755, 0o2755].into_iter().enumerate() {
        mode(bits);
        let (code, out, err) = verify();
        assert_eq!(code, 1, "verify accepted mode {bits:o}: {out}{err}");
        let refused = s(&root.join(format!("refused-{n}.json")));
        let (code, out, err) = sign(&refused);
        assert_eq!(code, 1, "sign accepted mode {bits:o}: {out}{err}");
        assert!(!Path::new(&refused).exists());
    }
}
