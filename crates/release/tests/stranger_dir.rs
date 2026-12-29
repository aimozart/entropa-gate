//! `verify` on a release directory somebody else sent: what is in it costs no more than the signed manifest allows, and its file names
//! are never printed raw. The program runs as a real process with a limit on its memory. Synthetic files only.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_release::manifest;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const MB: u64 = 1 << 20;

struct Release {
    dir: PathBuf,
    envelope: PathBuf,
    pubkey: String,
}
/// A signed release of `n` files of `size` zero bytes each.
fn release(tag: &str, n: usize, size: u64) -> Release {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("stranger-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("release");
    std::fs::create_dir_all(&dir).unwrap();
    let key = Probe::from_signing_key_hex(&"07".repeat(32)).unwrap();
    let files: Vec<(String, Vec<u8>)> = (0..n)
        .map(|i| (format!("tool-{i}"), vec![0; size as usize]))
        .collect();
    let text = manifest::build("tool", "1.0.0", &files, "{}").unwrap();
    for (name, _) in &files {
        sparse(&dir, name, size);
    }
    let envelope = root.join("manifest.json");
    std::fs::write(&envelope, manifest::sign(&text, &key).unwrap()).unwrap();
    Release {
        dir,
        envelope,
        pubkey: key.pubkey_hex(),
    }
}
/// A file of `size` zero bytes that takes no room on the disk, nor in an archive.
fn sparse(dir: &Path, name: &str, size: u64) {
    let f = std::fs::File::create(dir.join(name)).unwrap();
    f.set_len(size).unwrap();
}
/// `verify` with at most `mb` megabytes of address space: the exit code (none if it was ended by a signal) and what it said.
fn verify(r: &Release, mb: u64) -> (Option<i32>, String) {
    let o = Command::new("bash")
        .arg("-c")
        .arg(format!("ulimit -v {}; exec \"$@\"", mb * 1024))
        .arg("bash")
        .arg(env!("CARGO_BIN_EXE_entropa-release"))
        .arg("verify")
        .arg("--dir")
        .arg(&r.dir)
        .arg("--manifest")
        .arg(&r.envelope)
        .args(["--pubkey", &r.pubkey])
        .output()
        .unwrap();
    let said = [o.stdout, o.stderr].concat();
    (o.status.code(), String::from_utf8(said).unwrap())
}

#[test]
fn sd1_files_beside_a_manifest_with_a_bad_signature_are_not_read() {
    let r = release("sd1", 1, 10);
    assert_eq!(verify(&r, 200).0, Some(0), "control");
    let text = std::fs::read_to_string(&r.envelope).unwrap();
    std::fs::write(&r.envelope, text.replacen("1.0.0", "1.0.1", 1)).unwrap();
    for i in 0..5 {
        sparse(&r.dir, &format!("more-{i}"), 200 * MB);
    }
    let (code, said) = verify(&r, 200);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("the signature does not verify"), "{said}");
}

#[test]
fn sd2_a_file_the_manifest_does_not_list_is_refused_and_not_read() {
    let r = release("sd2", 1, 10);
    for i in 0..5 {
        sparse(&r.dir, &format!("more-{i}"), 200 * MB);
    }
    let (code, said) = verify(&r, 200);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("1 files listed, 6 given"), "{said}");
}

#[test]
fn sd3_a_listed_file_of_another_size_is_refused_and_not_read() {
    let r = release("sd3", 5, 10);
    for i in 0..5 {
        sparse(&r.dir, &format!("tool-{i}"), 200 * MB);
    }
    let (code, said) = verify(&r, 200);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("does not match the manifest"), "{said}");
}

#[test]
fn sd4_a_release_larger_than_the_memory_at_hand_is_verified() {
    let r = release("sd4", 5, 20 * MB);
    let (code, said) = verify(&r, 60);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("artifacts=5"), "{said}");
}

#[test]
fn sd5_a_file_name_with_control_characters_or_bytes_that_are_no_text_is_refused_and_never_printed_raw(
) {
    let cases: [&[&[u8]]; 4] = [
        &[b"\x1b[2Jtool-0"],
        &[b"tool-0\xff"],
        &[b"\x1b[2J\xfe", b"\x1b[2J\xff"],
        &[b"a\nOK tool 1.0.0 artifacts=1"],
    ];
    for names in cases {
        let r = release("sd5", names.len(), 10);
        for (i, name) in names.iter().enumerate() {
            let to = r.dir.join(std::ffi::OsStr::from_bytes(name));
            std::fs::rename(r.dir.join(format!("tool-{i}")), to).unwrap();
        }
        let (code, said) = verify(&r, 200);
        assert_eq!(code, Some(1), "{names:?}: {said}");
        let raw = said.trim_end().chars().any(char::is_control);
        assert!(!raw, "{names:?}: printed raw: {said:?}");
    }
}

// Unix only: makes links and a named pipe
#[cfg(unix)]
#[test]
fn sd6_every_change_of_the_directory_is_refused() {
    use std::os::unix::fs::symlink;
    type Change = fn(&Path);
    let changes: [(&str, Change); 13] = [
        ("a byte changed", |d| {
            std::fs::write(d.join("tool-1"), [0, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap()
        }),
        ("one byte less", |d| sparse(d, "tool-1", 9)),
        ("one byte more", |d| sparse(d, "tool-1", 11)),
        ("empty", |d| sparse(d, "tool-1", 0)),
        ("a file gone", |d| {
            std::fs::remove_file(d.join("tool-1")).unwrap()
        }),
        ("a file renamed", |d| {
            std::fs::rename(d.join("tool-1"), d.join("Tool-1")).unwrap()
        }),
        ("a hidden file more", |d| sparse(d, ".hidden", 0)),
        ("a folder more", |d| {
            std::fs::create_dir(d.join("more")).unwrap()
        }),
        ("a link to the same bytes", |d| {
            std::fs::rename(d.join("tool-1"), d.join("../elsewhere")).unwrap();
            symlink("../elsewhere", d.join("tool-1")).unwrap();
        }),
        ("a link to nothing", |d| {
            std::fs::remove_file(d.join("tool-1")).unwrap();
            symlink("nowhere", d.join("tool-1")).unwrap();
        }),
        ("a pipe", |d| {
            std::fs::remove_file(d.join("tool-1")).unwrap();
            let made = Command::new("mkfifo").arg(d.join("tool-1")).status();
            assert!(made.unwrap().success());
        }),
        ("a folder in a file's place", |d| {
            std::fs::remove_file(d.join("tool-1")).unwrap();
            std::fs::create_dir(d.join("tool-1")).unwrap();
        }),
        ("all files gone", |d| {
            for i in 0..3 {
                std::fs::remove_file(d.join(format!("tool-{i}"))).unwrap();
            }
        }),
    ];
    for (what, change) in changes {
        let r = release("sd6", 3, 10);
        assert_eq!(verify(&r, 200).0, Some(0), "control");
        change(&r.dir);
        let (code, said) = verify(&r, 200);
        assert_eq!(code, Some(1), "{what}: {said}");
        assert!(said.starts_with("refused: "), "{what}: {said}");
    }
}
