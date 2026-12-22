// F8: the oracles over one pack manifest, shared by the fuzz target (fuzz_targets/manifest.rs) and the replay test
// (tests/fuzz_replay_manifest.rs), so every seed and every crash found later is also a normal test.
//
// The manifest bytes are signed with a fixed synthetic key, so the parser behind the signature is reached. The pack
// directory holds a program, a model and a notice; beside it (outside the pack) sits a decoy file. Any manifest may be
// refused, never panic. A pack that verifies names only plain relative paths inside its directory, every one of them
// a regular file whose bytes hash to what the pack reports, its chain runs only listed components, and its manifest
// hash is the hash of the signed bytes.

/// The fixed synthetic signing seed.
pub const PACK_SEED: &str = "0707070707070707070707070707070707070707070707070707070707070707";
/// The files inside the pack directory.
pub const PACK_FILES: [(&str, &[u8]); 3] = [
    ("bin/detector", b"#fake detector program, never executed\n"),
    ("models/enc1.bin", b"fake model bytes 0123456789"),
    ("NOTICES/enc1.txt", b"enc1: synthetic test component. Apache-2.0.\n"),
];
/// A file beside the pack directory, which no pack may name.
pub const DECOY: (&str, &[u8]) = ("outside.bin", b"a file outside the pack");

/// The sha256 of `b` in lower-case hex.
pub fn sha_hex(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

/// Lay out `base`: the decoy at the top and the pack files under `base/pack`.
pub fn lay_out(base: &std::path::Path) {
    std::fs::write(base.join(DECOY.0), DECOY.1).expect("write the decoy");
    for (rel, bytes) in PACK_FILES {
        let p = base.join("pack").join(rel);
        std::fs::create_dir_all(p.parent().expect("a parent")).expect("make a pack directory");
        std::fs::write(p, bytes).expect("write a pack file");
    }
}

fn signer() -> &'static entropa_core::Probe {
    static P: std::sync::OnceLock<entropa_core::Probe> = std::sync::OnceLock::new();
    P.get_or_init(|| entropa_core::Probe::from_signing_key_hex(PACK_SEED).expect("a fixed synthetic seed"))
}

/// Check one manifest against the F8 oracles in a `base` made by [`lay_out`] (panics on a broken oracle).
pub fn check_pack(base: &std::path::Path, manifest: &[u8]) {
    let dir = base.join("pack");
    std::fs::write(dir.join("manifest.json"), manifest).expect("write the manifest");
    std::fs::write(dir.join("manifest.sig"), signer().sign_hex(manifest)).expect("write the signature");
    let Ok(p) = entropa_pack::verify(&dir, &signer().pubkey_hex()) else {
        return;
    };
    assert_eq!(p.manifest_sha256, sha_hex(manifest), "the manifest hash is not the hash of the signed bytes");
    let mut named = vec![(p.program.clone(), p.program_sha256.clone())];
    named.extend(p.components.iter().map(|c| (c.file.clone(), c.sha256.clone())));
    for (rel, sha) in &named {
        assert!(
            rel.components().all(|c| matches!(c, std::path::Component::Normal(_))),
            "a pack names a path that is not plain: {rel:?}"
        );
        let full = dir.join(rel);
        let meta = std::fs::symlink_metadata(&full).expect("a named file exists");
        assert!(meta.is_file(), "a named path is not a regular file: {rel:?}");
        let bytes = std::fs::read(&full).expect("a named file reads");
        assert_eq!(&sha_hex(&bytes), sha, "the reported hash is not the file's: {rel:?}");
        assert_ne!(bytes.as_slice(), DECOY.1, "a pack reaches the decoy outside it");
    }
    assert!(!p.chain.is_empty(), "a pack with an empty chain");
    for s in &p.chain {
        assert!(
            p.components.iter().any(|c| c.id == s.component),
            "the chain runs an unlisted component: {}",
            s.component
        );
    }
}
