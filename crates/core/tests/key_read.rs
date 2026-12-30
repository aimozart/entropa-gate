//! A key file is opened once: its mode is checked on the OPEN handle and the key is read from that same handle, so a file
//! swapped in at the path between the check and the read is never the one used.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::key_read::{open_lock, read_checked, read_regular, HeldLock, KeyRead};
use std::io::{Error, ErrorKind};
use std::path::PathBuf;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("keyread-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn k1_a_missing_file_and_a_directory_are_refused() {
    let d = dir("k1");
    assert_eq!(read_checked(&d.join("absent"), |_| true), KeyRead::Missing);
    assert_eq!(read_checked(&d, |_| true), KeyRead::NotAFile);
}

#[test]
fn k1b_what_is_there_but_cannot_be_opened_or_is_no_text_is_neither_missing_nor_a_directory() {
    let d = dir("k1b");
    let p = d.join("key");
    std::fs::write(&p, [0xff, 0xfe, 0x00, 0x41]).unwrap();
    assert_eq!(read_checked(&p, |_| true), KeyRead::Unreadable, "no text");
    // a name longer than any file system takes: an error that is neither of the two with a word of their own
    #[cfg(unix)]
    assert_eq!(
        read_checked(&d.join("k".repeat(5000)), |_| true),
        KeyRead::Unreadable,
        "a name that cannot be"
    );
}

#[test]
fn k2_the_check_decides_and_a_private_file_is_read() {
    let d = dir("k2");
    let p = d.join("key");
    std::fs::write(&p, "seed-one\n").unwrap();
    assert_eq!(read_checked(&p, |_| false), KeyRead::NotPrivate);
    assert_eq!(
        read_checked(&p, |_| true),
        KeyRead::Text("seed-one\n".to_string())
    );
}

#[test]
fn k3_a_file_swapped_in_during_the_check_is_never_read() {
    let d = dir("k3");
    let p = d.join("key");
    let other = d.join("other");
    std::fs::write(&p, "the-checked-key\n").unwrap();
    std::fs::write(&other, "a-swapped-in-key\n").unwrap();
    // the check runs on the open file; while it runs, someone replaces the file at the path
    let got = read_checked(&p, |_| {
        std::fs::rename(&other, &p).unwrap();
        true
    });
    assert_eq!(
        got,
        KeyRead::Text("the-checked-key\n".to_string()),
        "the key was read again by its path"
    );
    assert_eq!(
        std::fs::read_to_string(&p).unwrap(),
        "a-swapped-in-key\n",
        "the swap happened"
    );
}

#[test]
fn k4_the_three_key_loads_use_the_one_open() {
    for (file, src) in [
        ("gate/src/keys.rs", include_str!("../../gate/src/keys.rs")),
        (
            "platinum/src/lib.rs",
            include_str!("../../platinum/src/lib.rs"),
        ),
        (
            "release/src/lib.rs",
            include_str!("../../release/src/lib.rs"),
        ),
    ] {
        assert!(
            src.contains("read_checked("),
            "{file} does not load its key through read_checked"
        );
    }
}

#[test]
fn k5_a_held_lock_is_free_for_others_when_dropped_even_while_a_copy_of_the_file_is_open() {
    let d = dir("held");
    let at = d.join(".lock");
    let open = || open_lock(&at, || std::fs::File::create_new(&at)).unwrap();
    let f = open();
    f.try_lock().unwrap();
    // the copy a program being started holds is one of this kind
    let copy = f.try_clone().unwrap();
    let held = HeldLock::of(f);
    assert!(open().try_lock().is_err(), "held");
    drop(held);
    assert!(open().try_lock().is_ok(), "the lock lived on in a copy");
    drop(copy);
}

#[test]
fn k6_a_lock_file_is_made_only_where_there_is_nothing_and_an_error_of_making_it_is_the_answer() {
    let d = dir("k6");
    let at = d.join(".lock");
    let _ = std::fs::remove_file(&at);
    let made = open_lock(&at, || std::fs::File::create_new(&at));
    assert!(made.is_ok() && at.is_file(), "nothing was there: {made:?}");
    // a file that is there is opened, and nobody asks for a new one
    std::fs::write(&at, "kept").unwrap();
    assert!(open_lock(&at, || panic!("a second file is made")).is_ok());
    assert_eq!(std::fs::read_to_string(&at).unwrap(), "kept");
    // a directory in its place is refused as what it is
    let e = open_lock(&d, || panic!("a file is made for a directory")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
    let e = open_lock(&d.join("absent"), || {
        Err(Error::from(ErrorKind::PermissionDenied))
    })
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied, "why it was not made");
}

#[test]
fn k7_a_lock_file_that_another_process_made_at_the_same_moment_is_opened() {
    let at = dir("k7").join(".lock");
    let _ = std::fs::remove_file(&at);
    let opened = open_lock(&at, || {
        std::fs::write(&at, "of the other").unwrap();
        std::fs::File::create_new(&at)
    });
    let text = std::io::read_to_string(opened.unwrap()).unwrap();
    assert_eq!(text, "of the other");
}

// Unix only: making a link needs a right of its own on Windows
#[cfg(unix)]
#[test]
fn k8_a_link_that_leads_nowhere_is_no_lock_file_and_nothing_is_made_at_its_other_end() {
    let d = dir("k8");
    let (at, other) = (d.join(".lock"), d.join("elsewhere"));
    let _ = std::fs::remove_file(&at);
    std::os::unix::fs::symlink(&other, &at).unwrap();
    let e = open_lock(&at, || std::fs::File::create_new(&at)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound);
    assert!(!other.exists(), "a file was made at the other end");
}

#[test]
fn k9_a_regular_file_is_read_whole_and_anything_else_is_an_error() {
    let d = dir("k9");
    let p = d.join("file");
    for bytes in [&b""[..], &[0], &[1], &[0xff, 0, 7, 10]] {
        std::fs::write(&p, bytes).unwrap();
        assert_eq!(read_regular(&p).unwrap(), bytes);
    }
    assert_eq!(
        read_regular(&d).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let absent = read_regular(&d.join("absent")).unwrap_err();
    assert_eq!(absent.kind(), ErrorKind::NotFound);
}
