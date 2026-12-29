//! The scratch folder the tests use: gone after a pass, kept after a failure, and nothing else is ever removed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod scratch;
use scratch::Scratch;
use std::path::{Path, PathBuf};

fn name(tag: &str) -> String {
    format!("nodecore-scratch-{tag}-{}", std::process::id())
}
fn fill(d: &Path) {
    std::fs::create_dir_all(d.join("a/b")).unwrap();
    std::fs::write(d.join("a/b/file"), "x").unwrap();
}

#[test]
fn sf1_a_folder_is_gone_after_a_pass() {
    let at: PathBuf = {
        let s = Scratch::new(&name("sf1"));
        fill(&s);
        s.to_path_buf()
    };
    assert!(!at.exists(), "left behind: {}", at.display());
}

#[test]
fn sf2_a_folder_is_kept_after_a_failure() {
    let n = name("sf2");
    let at = std::env::temp_dir().join(&n);
    let failed = std::thread::spawn(move || {
        let s = Scratch::new(&n);
        fill(&s);
        panic!("a test that fails");
    })
    .join();
    assert!(failed.is_err());
    assert!(
        at.join("a/b/file").is_file(),
        "a failed test keeps its files"
    );
    std::fs::remove_dir_all(&at).unwrap();
}

#[test]
fn sf3_a_folder_that_was_there_before_is_never_removed() {
    let at = std::env::temp_dir().join(name("sf3"));
    fill(&at);
    drop(Scratch::new(&name("sf3")));
    assert!(
        at.join("a/b/file").is_file(),
        "it was not this test's folder"
    );
    std::fs::remove_dir_all(&at).unwrap();
}

#[test]
fn sf4_a_neighbour_with_a_longer_name_and_what_a_link_points_to_stay() {
    let outside = Scratch::new(&name("sf4-outside"));
    fill(&outside);
    {
        let s = Scratch::new(&name("sf4"));
        fill(&s);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&*outside, s.join("link")).unwrap();
    }
    assert!(!std::env::temp_dir().join(name("sf4")).exists());
    assert!(outside.join("a/b/file").is_file());
}
