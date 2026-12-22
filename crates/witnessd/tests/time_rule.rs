//! The witness service says at start-up whether the checkpoint time rule is active for its state store, and with
//! WITNESS_REQUIRE_TIME=1 refuses to start with a store that keeps no checkpoint times. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_witness::{State, StateStore, StoreError};
use entropa_witnessd::{time_rule, FileStateStore};

/// A state store that implements only the old methods: it keeps no checkpoint times.
struct OldStore;
impl StateStore for OldStore {
    fn get(&self, _: &str) -> Result<Option<(State, String)>, StoreError> {
        Ok(None)
    }
    fn compare_and_swap(&self, _: &str, _: Option<&str>, _: &State) -> Result<(), StoreError> {
        Ok(())
    }
    fn record_equivocation(&self, _: &str, _: &str) -> Result<(), StoreError> {
        Ok(())
    }
}

#[test]
fn tr1_a_store_without_times_is_logged_as_inactive_and_refused_when_times_are_required() {
    let keeps = OldStore.stores_time();
    let line = time_rule(keeps, None).expect("starts when times are not required");
    assert!(line.contains("inactive"), "start-up line: {line:?}");
    let line = time_rule(keeps, Some("")).expect("empty is unset");
    assert!(line.contains("inactive"), "start-up line: {line:?}");
    let e = time_rule(keeps, Some("1"))
        .expect_err("WITNESS_REQUIRE_TIME=1 must refuse a store without times");
    assert!(e.contains("WITNESS_REQUIRE_TIME"), "{e}");
}

#[test]
fn tr2_the_file_store_is_logged_as_active_and_starts_when_times_are_required() {
    let d = std::env::temp_dir().join(format!("wtime-rule-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let keeps = FileStateStore::open(&d).unwrap().stores_time();
    for require in [None, Some("1")] {
        let line = time_rule(keeps, require).unwrap();
        assert!(
            line.contains("active") && !line.contains("inactive"),
            "start-up line: {line:?}"
        );
    }
}

#[test]
fn tr3_any_other_value_of_witness_require_time_is_refused() {
    for v in ["0", "yes", "true", " 1", "2"] {
        assert!(time_rule(true, Some(v)).is_err(), "{v:?} was accepted");
    }
}
