//! Detector packs: a signed directory is verified (signature first, then shape, wire, paths, hashes, licences, attribution, chain,
//! no extra file) before it is installed, listed or loaded. Fake program and model bytes only; a fixed test key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_pack::{install, list, load_installed, verify, PackError, WIRE_VERSION};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const SEED: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const OTHER_SEED: &str = "0909090909090909090909090909090909090909090909090909090909090909";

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

const PROGRAM: &[u8] = b"#fake detector program, never executed by these tests\n";
const MODEL: &[u8] = b"fake model bytes 0123456789";
const NOTICE: &[u8] = b"enc1: synthetic test component. Copyright the test authors. Apache-2.0.\n";

/// The files of a valid pack, and its manifest.
fn files() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("bin/detector", PROGRAM),
        ("models/enc1.bin", MODEL),
        ("NOTICES/enc1.txt", NOTICE),
    ]
}
fn manifest() -> Value {
    json!({
        "format": 1,
        "name": "e1-demo",
        "version": "1.0.0",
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

/// Write a pack directory: the given files, the manifest bytes, and a signature over exactly those bytes by `signer`.
fn write_pack(dir: &Path, files: &[(&str, &[u8])], manifest: &[u8], signer: &Probe) -> PathBuf {
    for (rel, bytes) in files {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
    }
    std::fs::write(dir.join("manifest.json"), manifest).unwrap();
    std::fs::write(dir.join("manifest.sig"), signer.sign_hex(manifest)).unwrap();
    dir.to_path_buf()
}
fn good(dir: &Path) -> PathBuf {
    let m = serde_json::to_vec_pretty(&manifest()).unwrap();
    write_pack(dir, &files(), &m, &key())
}
/// A pack whose manifest is changed by `f`, then signed (so only the change is wrong).
fn with(dir: &Path, f: impl FnOnce(&mut Value)) -> PathBuf {
    let mut v = manifest();
    f(&mut v);
    write_pack(
        dir,
        &files(),
        &serde_json::to_vec_pretty(&v).unwrap(),
        &key(),
    )
}
fn code(r: Result<entropa_pack::Pack, PackError>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => e.as_str(),
    }
}

#[test]
fn p1_a_valid_pack_verifies_installs_and_lists_and_the_installed_copy_verifies() {
    let t = tempfile::tempdir().unwrap();
    let src = good(&t.path().join("src"));
    let p = verify(&src, &pubkey()).expect("a valid pack verifies");
    assert_eq!((p.name.as_str(), p.version.as_str()), ("e1-demo", "1.0.0"));
    assert_eq!(
        p.manifest_sha256,
        sha(&std::fs::read(src.join("manifest.json")).unwrap())
    );
    assert_eq!(p.program_sha256, sha(PROGRAM));
    assert_eq!(p.components.len(), 1);
    assert_eq!(p.chain[0].unsure, Some((600, 990)));
    let data = t.path().join("node");
    let (installed, fresh) = install(&src, &pubkey(), &data).expect("installs");
    assert!(fresh);
    assert_eq!(installed.dir, data.join("packs/e1-demo/1.0.0"));
    assert_eq!(installed.manifest_sha256, p.manifest_sha256);
    assert_eq!(code(verify(&installed.dir, &pubkey())), "ok");
    // the same pack again: nothing written, not fresh
    let (_, again) = install(&src, &pubkey(), &data).unwrap();
    assert!(!again);
    let l = list(&data, &pubkey());
    assert_eq!(l.len(), 1);
    assert_eq!((l[0].0.as_str(), l[0].1.as_str()), ("e1-demo", "1.0.0"));
    assert!(l[0].2.is_ok());
}

#[test]
fn p2_a_file_swapped_after_install_is_caught_by_list_verify_and_load() {
    let t = tempfile::tempdir().unwrap();
    let src = good(&t.path().join("src"));
    let data = t.path().join("node");
    let (p, _) = install(&src, &pubkey(), &data).unwrap();
    for f in ["models/enc1.bin", "bin/detector", "NOTICES/enc1.txt"] {
        let d = t.path().join(format!("node-{}", f.replace('/', "-")));
        let (q, _) = install(&src, &pubkey(), &d).unwrap();
        std::fs::write(q.dir.join(f), b"swapped").unwrap();
        assert_eq!(code(verify(&q.dir, &pubkey())), "hash_mismatch", "{f}");
        assert_eq!(
            list(&d, &pubkey())[0].2.clone().err(),
            Some(PackError::HashMismatch),
            "{f}"
        );
        assert_eq!(
            load_installed(&d, "e1-demo", "1.0.0", &p.manifest_sha256, &pubkey()).err(),
            Some(PackError::HashMismatch),
            "{f}"
        );
    }
}

#[test]
fn p3_anything_the_manifest_does_not_list_is_an_extra_file() {
    let t = tempfile::tempdir().unwrap();
    let a = good(&t.path().join("a"));
    std::fs::write(a.join("models/extra.bin"), b"x").unwrap();
    assert_eq!(code(verify(&a, &pubkey())), "extra_file");
    let b = good(&t.path().join("b"));
    std::fs::create_dir_all(b.join("empty-dir")).unwrap();
    assert_eq!(code(verify(&b, &pubkey())), "extra_file");
    let c = good(&t.path().join("c"));
    std::fs::write(c.join(".hidden"), b"x").unwrap();
    assert_eq!(code(verify(&c, &pubkey())), "extra_file");
    #[cfg(unix)]
    {
        let d = good(&t.path().join("d"));
        std::os::unix::fs::symlink(d.join("models/enc1.bin"), d.join("models/link.bin")).unwrap();
        assert_eq!(code(verify(&d, &pubkey())), "extra_file");
    }
}

#[test]
fn p4_a_licence_missing_or_not_in_the_allow_list_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let a = with(&t.path().join("a"), |v| {
        v["components"][0]
            .as_object_mut()
            .unwrap()
            .remove("license");
    });
    assert_eq!(code(verify(&a, &pubkey())), "bad_manifest");
    for (i, lic) in [
        "GPL-3.0-only",
        "MIT OR GPL-3.0-only",
        "",
        "mit",
        "Apache-2.0 WITH LLVM-exception",
    ]
    .iter()
    .enumerate()
    {
        let d = with(&t.path().join(format!("l{i}")), |v| {
            v["components"][0]["license"] = json!(lic)
        });
        assert_eq!(code(verify(&d, &pubkey())), "license_refused", "{lic:?}");
    }
}

#[test]
fn p5_a_path_that_leaves_the_pack_or_is_not_plain_is_refused() {
    let t = tempfile::tempdir().unwrap();
    for (i, bad) in [
        "../x",
        "/etc/passwd",
        "models/../../x",
        "./models/enc1.bin",
        "models//enc1.bin",
        "models\\enc1.bin",
        "",
    ]
    .iter()
    .enumerate()
    {
        let d = with(&t.path().join(format!("p{i}")), |v| {
            v["components"][0]["file"] = json!(bad)
        });
        assert_eq!(code(verify(&d, &pubkey())), "path_escape", "{bad:?}");
    }
    #[cfg(unix)]
    {
        // the listed file is a link: to a file inside the pack, and to one outside
        let outside = t.path().join("outside.bin");
        std::fs::write(&outside, MODEL).unwrap();
        for (i, target) in [PathBuf::from("models/real.bin"), outside]
            .iter()
            .enumerate()
        {
            let d = good(&t.path().join(format!("link{i}")));
            std::fs::remove_file(d.join("models/enc1.bin")).unwrap();
            if i == 0 {
                std::fs::write(d.join("models/real.bin"), MODEL).unwrap();
            }
            let tgt = if target.is_absolute() {
                target.clone()
            } else {
                d.join(target)
            };
            #[cfg(unix)]
            std::os::unix::fs::symlink(&tgt, d.join("models/enc1.bin")).unwrap();
            assert_eq!(
                code(verify(&d, &pubkey())),
                "path_escape",
                "link to {target:?}"
            );
        }
        // a directory on the way is a link
        let d = good(&t.path().join("dirlink"));
        let real = t.path().join("realmodels");
        std::fs::rename(d.join("models"), &real).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, d.join("models")).unwrap();
        assert_eq!(code(verify(&d, &pubkey())), "path_escape");
    }
}

#[test]
fn p6_a_manifest_changed_after_signing_or_signed_by_another_key_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let a = good(&t.path().join("a"));
    let mut m = std::fs::read(a.join("manifest.json")).unwrap();
    let i = m.iter().position(|b| *b == b'9').unwrap();
    m[i] = b'8';
    std::fs::write(a.join("manifest.json"), &m).unwrap();
    assert_eq!(code(verify(&a, &pubkey())), "bad_signature");
    let b = good(&t.path().join("b"));
    let mut m = std::fs::read(b.join("manifest.json")).unwrap();
    m.push(b'\n');
    std::fs::write(b.join("manifest.json"), &m).unwrap();
    assert_eq!(
        code(verify(&b, &pubkey())),
        "bad_signature",
        "whitespace only"
    );
    let c = t.path().join("c");
    let mbytes = serde_json::to_vec_pretty(&manifest()).unwrap();
    write_pack(
        &c,
        &files(),
        &mbytes,
        &Probe::from_signing_key_hex(OTHER_SEED).unwrap(),
    );
    assert_eq!(code(verify(&c, &pubkey())), "bad_signature");
    let d = good(&t.path().join("d"));
    std::fs::remove_file(d.join("manifest.sig")).unwrap();
    assert_eq!(code(verify(&d, &pubkey())), "bad_signature");
}

#[test]
fn p7_another_wire_version_is_refused() {
    let t = tempfile::tempdir().unwrap();
    for (i, w) in [json!(WIRE_VERSION + 1), json!(0), json!("1")]
        .iter()
        .enumerate()
    {
        let d = with(&t.path().join(format!("w{i}")), |v| v["wire"] = w.clone());
        let want = if w.is_u64() {
            "wire_mismatch"
        } else {
            "bad_manifest"
        };
        assert_eq!(code(verify(&d, &pubkey())), want, "{w}");
    }
}

#[test]
fn p8_a_component_without_its_attribution_file_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let a = good(&t.path().join("a"));
    std::fs::remove_file(a.join("NOTICES/enc1.txt")).unwrap();
    std::fs::remove_dir(a.join("NOTICES")).unwrap();
    assert_eq!(code(verify(&a, &pubkey())), "no_attribution");
    let b = with(&t.path().join("b"), |v| {
        v["components"][0]
            .as_object_mut()
            .unwrap()
            .remove("attribution");
    });
    assert_eq!(code(verify(&b, &pubkey())), "bad_manifest");
}

#[test]
fn p9_installing_another_pack_under_the_same_name_and_version_never_overwrites() {
    let t = tempfile::tempdir().unwrap();
    let data = t.path().join("node");
    let (p, _) = install(&good(&t.path().join("a")), &pubkey(), &data).unwrap();
    let before: Vec<Vec<u8>> = ["manifest.json", "manifest.sig", "models/enc1.bin"]
        .iter()
        .map(|f| std::fs::read(p.dir.join(f)).unwrap())
        .collect();
    let other = with(&t.path().join("b"), |v| {
        v["chain"][0]["threshold_milli"] = json!(500)
    });
    assert_eq!(
        install(&other, &pubkey(), &data).err(),
        Some(PackError::VersionConflict)
    );
    let after: Vec<Vec<u8>> = ["manifest.json", "manifest.sig", "models/enc1.bin"]
        .iter()
        .map(|f| std::fs::read(p.dir.join(f)).unwrap())
        .collect();
    assert_eq!(before, after);
    // a pack that fails verification is never installed
    let bad = good(&t.path().join("c"));
    std::fs::write(bad.join("models/enc1.bin"), b"changed").unwrap();
    let d2 = t.path().join("node2");
    assert_eq!(
        install(&bad, &pubkey(), &d2).err(),
        Some(PackError::HashMismatch)
    );
    assert!(!d2.join("packs").exists());
}

#[test]
fn p10_loading_checks_the_policy_pin_and_the_chain_and_an_unknown_pack_is_not_installed() {
    let t = tempfile::tempdir().unwrap();
    let data = t.path().join("node");
    let (p, _) = install(&good(&t.path().join("a")), &pubkey(), &data).unwrap();
    assert_eq!(
        load_installed(&data, "e1-demo", "1.0.0", &p.manifest_sha256, &pubkey())
            .map(|q| q.manifest_sha256),
        Ok(p.manifest_sha256.clone())
    );
    assert_eq!(
        load_installed(&data, "e1-demo", "1.0.0", &"cc".repeat(32), &pubkey()).err(),
        Some(PackError::PinMismatch)
    );
    assert_eq!(
        load_installed(&data, "e1-demo", "9.9.9", &p.manifest_sha256, &pubkey()).err(),
        Some(PackError::NotInstalled)
    );
    assert_eq!(
        load_installed(&data, "../e1-demo", "1.0.0", &p.manifest_sha256, &pubkey()).err(),
        Some(PackError::PathEscape)
    );
    for (i, chain) in [
        json!([]),
        json!([{ "component": "nope", "threshold_milli": 990 }]),
        json!([{ "component": "enc1", "threshold_milli": 1001 }]),
        json!([{ "component": "enc1", "threshold_milli": 990, "unsure": [990, 600] }]),
        json!([{ "component": "enc1", "threshold_milli": 990, "unsure": [600, 1001] }]),
    ]
    .iter()
    .enumerate()
    {
        let d = with(&t.path().join(format!("c{i}")), |v| {
            v["chain"] = chain.clone()
        });
        assert_eq!(code(verify(&d, &pubkey())), "bad_chain", "{chain}");
    }
}

#[test]
fn p12_the_pack_crate_holds_no_network_code() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs")).unwrap();
    for bad in [
        "TcpStream",
        "UdpSocket",
        "std::net",
        "http://",
        "https://",
        "reqwest",
        "ureq",
        "hyper",
    ] {
        assert!(!src.contains(bad), "{bad}");
    }
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let deps = manifest.split("[dev-dependencies]").next().unwrap();
    for bad in ["reqwest", "ureq", "hyper", "tokio", "curl"] {
        assert!(!deps.contains(bad), "{bad}");
    }
}

// Unix only: makes symbolic links (std::os::unix::fs::symlink)
#[cfg(unix)]
#[test]
fn p13_a_link_at_packs_the_pack_name_or_the_version_is_never_followed() {
    let t = tempfile::tempdir().unwrap();
    let src = good(&t.path().join("src"));
    let pin = verify(&src, &pubkey()).unwrap().manifest_sha256;
    // a valid pack installed elsewhere, which a link points at
    let elsewhere = t.path().join("elsewhere");
    install(&src, &pubkey(), &elsewhere).unwrap();
    let real_packs = elsewhere.join("packs");
    type Make<'a> = Box<dyn Fn(&Path) + 'a>;
    let cases: [(&str, Make); 3] = [
        (
            "version",
            Box::new(|d: &Path| {
                std::fs::create_dir_all(d.join("packs/e1-demo")).unwrap();
                std::os::unix::fs::symlink(
                    real_packs.join("e1-demo/1.0.0"),
                    d.join("packs/e1-demo/1.0.0"),
                )
                .unwrap();
            }),
        ),
        (
            "name",
            Box::new(|d: &Path| {
                std::fs::create_dir_all(d.join("packs")).unwrap();
                std::os::unix::fs::symlink(real_packs.join("e1-demo"), d.join("packs/e1-demo"))
                    .unwrap();
            }),
        ),
        (
            "packs",
            Box::new(|d: &Path| {
                std::fs::create_dir_all(d).unwrap();
                std::os::unix::fs::symlink(&real_packs, d.join("packs")).unwrap();
            }),
        ),
    ];
    for (level, make) in cases {
        let data = t.path().join(format!("data-{level}"));
        make(&data);
        assert_eq!(
            code(load_installed(&data, "e1-demo", "1.0.0", &pin, &pubkey())),
            "path_escape",
            "load_installed through a link at the {level} level"
        );
        assert_eq!(
            code(entropa_pack::find_installed(&data, &pin, &pubkey())),
            "path_escape",
            "find_installed through a link at the {level} level"
        );
        let l = list(&data, &pubkey());
        assert!(
            !l.is_empty()
                && l.iter()
                    .all(|(_, _, r)| r.as_ref().err() == Some(&PackError::PathEscape)),
            "list through a link at the {level} level: {:?}",
            l.iter()
                .map(|(n, v, r)| (n.clone(), v.clone(), code(r.clone())))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            code(install(&src, &pubkey(), &data).map(|x| x.0)),
            "path_escape",
            "install into a node whose {level} level is a link"
        );
    }
}

// Unix only: install is Unix only (it makes the installed files private)
#[cfg(unix)]
#[test]
fn p14_a_source_that_changes_during_install_never_leaves_a_wrong_copy_under_the_version_name() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let t = tempfile::tempdir().unwrap();
    let src = good(&t.path().join("src"));
    let model = src.join("models/enc1.bin");
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, m2, tmp_dir) = (stop.clone(), model.clone(), t.path().to_path_buf());
    // another writer swaps the model file between the good bytes and other bytes, each swap a whole-file rename
    let flipper = std::thread::spawn(move || {
        let mut i = 0u64;
        while !s2.load(Ordering::Relaxed) {
            let tmp = tmp_dir.join(format!("swap-{i}"));
            std::fs::write(
                &tmp,
                if i.is_multiple_of(2) {
                    &b"other model bytes"[..]
                } else {
                    MODEL
                },
            )
            .unwrap();
            std::fs::rename(&tmp, &m2).unwrap();
            i += 1;
        }
    });
    let mut wrong = vec![];
    for attempt in 0..300 {
        let data = t.path().join(format!("data-{attempt}"));
        let r = install(&src, &pubkey(), &data);
        let dest = data.join("packs/e1-demo/1.0.0");
        match r {
            Ok((p, true)) => {
                if verify(&dest, &pubkey()).map(|q| q.manifest_sha256) != Ok(p.manifest_sha256) {
                    wrong.push(format!(
                        "{attempt}: installed, but the copy does not verify"
                    ));
                }
            }
            Ok((_, false)) => wrong.push(format!("{attempt}: already installed in a fresh node")),
            Err(e) => {
                if std::fs::symlink_metadata(&dest).is_ok() {
                    wrong.push(format!(
                        "{attempt}: refused {} but left a copy under the version name",
                        e.as_str()
                    ));
                }
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    flipper.join().unwrap();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn p15_a_manifest_that_names_one_file_for_two_roles_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let mut v = manifest();
    v["program"] = json!({ "file": "models/enc1.bin", "sha256": sha(MODEL) });
    let m = serde_json::to_vec_pretty(&v).unwrap();
    let dir = write_pack(
        &t.path().join("src"),
        &[("models/enc1.bin", MODEL), ("NOTICES/enc1.txt", NOTICE)],
        &m,
        &key(),
    );
    assert_eq!(code(verify(&dir, &pubkey())), "bad_manifest");
}

// Unix only: install is Unix only (it makes the installed files private)
#[cfg(unix)]
#[test]
fn p16_list_names_an_install_that_did_not_finish() {
    let t = tempfile::tempdir().unwrap();
    let src = good(&t.path().join("src"));
    let data = t.path().join("data");
    install(&src, &pubkey(), &data).unwrap();
    std::fs::create_dir_all(data.join("packs/e1-demo/.incoming-1.0.0-1-2")).unwrap();
    let l: Vec<(String, String, &str)> = list(&data, &pubkey())
        .into_iter()
        .map(|(n, v, r)| (n, v, code(r)))
        .collect();
    assert_eq!(
        l,
        vec![
            (
                "e1-demo".into(),
                ".incoming-1.0.0-1-2".into(),
                "incomplete_install"
            ),
            ("e1-demo".into(), "1.0.0".into(), "ok"),
        ]
    );
    assert!(
        data.join("packs/e1-demo/.incoming-1.0.0-1-2").is_dir(),
        "it is named, never deleted"
    );
}

/// Installs of one pack that run at the same moment all succeed, and exactly one of them is the fresh one.
#[test]
fn pi1_the_same_pack_installed_at_the_same_moment_is_never_a_conflict() {
    let t = tempfile::tempdir().unwrap();
    let src = good(&t.path().join("src"));
    for round in 0..20 {
        let data = t.path().join(format!("node{round}"));
        let start = std::sync::Barrier::new(8);
        let results: Vec<_> = std::thread::scope(|s| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        install(&src, &pubkey(), &data).map(|(_, fresh)| fresh)
                    })
                })
                .collect();
            threads.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let refused: Vec<_> = results.iter().filter_map(|r| r.as_ref().err()).collect();
        assert!(refused.is_empty(), "round {round}: {refused:?}");
        let fresh = results.iter().filter(|r| matches!(r, Ok(true))).count();
        assert_eq!(fresh, 1, "round {round}");
    }
}

/// What `list` shows for a node: every entry with its result.
fn listed(data: &Path) -> Vec<(String, &'static str)> {
    list(data, &pubkey())
        .into_iter()
        .map(|(_, version, r)| (version, code(r)))
        .collect()
}

/// An install that lost the race removes its own working directory: the node shows the installed pack and nothing else.
#[test]
fn pi2_a_lost_race_leaves_no_unfinished_install() {
    let t = tempfile::tempdir().unwrap();
    let src = good(&t.path().join("src"));
    for round in 0..20 {
        let data = t.path().join(format!("node{round}"));
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    start.wait();
                    install(&src, &pubkey(), &data).unwrap();
                });
            }
        });
        assert_eq!(listed(&data), [("1.0.0".into(), "ok")], "round {round}");
    }
}

/// Two different packs under one name and version: one is installed, the other is a conflict, also when both start at once.
#[test]
fn pi3_another_pack_of_the_same_version_at_the_same_moment_is_still_a_conflict() {
    let t = tempfile::tempdir().unwrap();
    let a = good(&t.path().join("a"));
    let b = with(&t.path().join("b"), |v| {
        v["matrix"]["set_sha256"] = json!("cc".repeat(32));
    });
    for round in 0..20 {
        let data = t.path().join(format!("node{round}"));
        let start = std::sync::Barrier::new(8);
        let results: Vec<_> = std::thread::scope(|s| {
            let threads: Vec<_> = (0..8)
                .map(|i| {
                    let src = if i % 2 == 0 { &a } else { &b };
                    let (start, data) = (&start, &data);
                    s.spawn(move || {
                        start.wait();
                        (i % 2, install(src, &pubkey(), data))
                    })
                })
                .collect();
            threads.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let winners: Vec<usize> = results
            .iter()
            .filter(|(_, r)| matches!(r, Ok((_, true))))
            .map(|(which, _)| *which)
            .collect();
        assert_eq!(winners.len(), 1, "round {round}");
        for (which, r) in &results {
            match r {
                Ok(_) => assert_eq!(*which, winners[0], "round {round}: another pack accepted"),
                Err(e) => {
                    assert_ne!(*which, winners[0], "round {round}: {e:?}");
                    assert_eq!(*e, PackError::VersionConflict, "round {round}");
                }
            }
        }
        assert_eq!(listed(&data), [("1.0.0".into(), "ok")], "round {round}");
    }
}
