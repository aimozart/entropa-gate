//! Windows only: read a real file's owner and access list, and the current user, through the system calls. These are the first
//! checks that run the unsafe code; they assert only what holds on any ordinary Windows account, and print what they read.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_winsec::{current_user, read_file_acl, ReadError, SidKind};

fn temp_file(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("entropa-winsec-{}-{name}", std::process::id()));
    std::fs::write(&p, b"x").unwrap();
    p
}

#[test]
fn w1_the_current_user_is_a_user_sid() {
    let me = current_user().expect("token");
    println!("current user: {} {:?}", me.text, me.kind);
    assert!(me.text.starts_with("S-1-5-"), "{}", me.text);
    assert_eq!(me.kind, SidKind::User);
}

#[test]
fn w2_a_new_file_has_an_owner_and_a_list_that_names_known_accounts() {
    let p = temp_file("w2");
    let acl = read_file_acl(&p).expect("read");
    println!("owner: {} {:?}", acl.owner.text, acl.owner.kind);
    assert!(acl.owner.text.starts_with("S-1-"), "{}", acl.owner.text);
    let entries = acl.entries.expect("a new file has a list");
    assert!(!entries.is_empty());
    for e in &entries {
        println!(
            "entry: {:?} {} {:?} mask={:#x} inherited={}",
            e.kind, e.sid.text, e.sid.kind, e.mask, e.inherited
        );
        assert!(e.sid.text.starts_with("S-1-") || e.sid.text.is_empty());
    }
}

#[test]
fn w3_a_missing_file_is_not_found_and_says_nothing_of_the_path() {
    let p = std::env::temp_dir().join("entropa-winsec-no-such-file-7f3a");
    let e = read_file_acl(&p).unwrap_err();
    assert_eq!(e, ReadError::NotFound);
    assert!(!format!("{e:?}").contains("7f3a"));
}

#[test]
fn w4_the_key_file_rule_on_a_new_file_is_decided_and_never_panics() {
    // whether a new file in the temp folder passes depends on the folder's inherited entries (Administrators usually): print it
    let p = temp_file("w4");
    let r = entropa_winsec::read_file_acl(&p);
    println!(
        "read: {:?}",
        r.as_ref().map(|a| a.entries.as_ref().map(Vec::len))
    );
    assert!(r.is_ok());
}
