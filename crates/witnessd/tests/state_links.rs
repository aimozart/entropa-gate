//! A state is written into a file of the witness's own: what somebody left at the temporary name, a link to another file or a second name
//! of one, is taken away and never written through. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_witness::{State, StateStore};
use entropa_witnessd::FileStateStore;
use std::path::Path;

type Make = fn(&Path, &Path) -> std::io::Result<()>;

fn left_there(tag: &str, make: Make) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let t = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "links-{}-{}-{nanos}",
        tag.replace(' ', "-"),
        std::process::id()
    ));
    let dir = t.join("state");
    let store = FileStateStore::open(&dir).unwrap();
    let id = "ab".repeat(32);
    let other = t.join("other-file");
    std::fs::write(&other, "kept").unwrap();
    make(&other, &dir.join(format!("{id}.tmp"))).unwrap();
    let state = State {
        size: 3,
        root: [7; 32],
    };
    store.compare_and_swap(&id, None, &state).unwrap();
    assert_eq!(std::fs::read(&other).unwrap(), b"kept", "{tag}");
    let at = dir.join(format!("{id}.state"));
    let text = std::fs::read_to_string(&at).unwrap();
    assert_eq!(text, format!("3 {}\n", "07".repeat(32)), "{tag}");
    assert!(std::fs::symlink_metadata(&at).unwrap().is_file(), "{tag}");
}

#[test]
fn sl1_a_second_name_of_another_file_is_not_written_through() {
    left_there("a hard link", |other, at| std::fs::hard_link(other, at));
}

#[cfg(unix)]
#[test]
fn sl2_a_link_to_another_file_is_not_written_through() {
    left_there("a link", |other, at| std::os::unix::fs::symlink(other, at));
}

/// What a stop left there is written over, as before.
#[test]
fn sl3_half_a_state_that_a_stop_left_is_written_over() {
    left_there("half a state", |_, at| std::fs::write(at, "3 07"));
}
