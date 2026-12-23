//! A state file written before checkpoint times were kept (`<size> <root hex>` and a newline, the earlier writer's only
//! form) is still read: same size and root, no time. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_witness::{log_id_for, StateStore};
use entropa_witnessd::FileStateStore;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("old-state-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn os1_a_state_file_in_the_earlier_writers_form_is_read_with_no_time() {
    let d = tmp("os1");
    let log_id = log_id_for(&"ab".repeat(32));
    let root = "42327f2ff68ea1829660cf76018cd70ffcbaef3cbc154cafc711cdf736534408";
    // exactly what the earlier writer wrote: format!("{} {}\n", size, hex::encode(root))
    std::fs::write(d.join(format!("{log_id}.state")), format!("8 {root}\n")).unwrap();
    let store = FileStateStore::open(&d).unwrap();
    let (st, time, _) = store
        .get_with_time(&log_id)
        .unwrap()
        .expect("the old state is read");
    assert_eq!(st.size, 8);
    assert_eq!(hex::encode(st.root), root);
    assert_eq!(time, None);
}
