#![no_main]
use libfuzzer_sys::fuzz_target;

include!("pack_check.rs");

fn base() -> &'static std::path::Path {
    static B: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    B.get_or_init(|| {
        let t = tempfile::tempdir().expect("a temporary directory");
        lay_out(t.path());
        t
    })
    .path()
}

// Any manifest bytes, signed with the fixed key, through the pack verifier; what it accepts must meet pack_check.rs.
fuzz_target!(|data: &[u8]| {
    check_pack(base(), data);
});
