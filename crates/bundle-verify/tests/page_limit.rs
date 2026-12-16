//! The page refuses a file over the limit before it asks the module for a buffer (so a huge file shows "larger than
//! 5 MiB", not a stopped checker), and treats a zero buffer address as that same answer. Reads the page source.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

fn page() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/web/page.js")).unwrap()
}

#[test]
fn pl1_the_page_checks_the_size_before_it_reserves() {
    let p = page();
    let limit = format!("{}", entropa_ledger::MAX_BUNDLE_BYTES);
    let check = p
        .find(&format!("bytes.length>{limit}"))
        .expect("the page compares the file size with the limit");
    let reserve = p
        .find("input_reserve(")
        .expect("the page reserves the input");
    assert!(check < reserve, "the size check comes after input_reserve");
    let after = &p[check..reserve];
    assert!(
        after.contains("show(3,null)"),
        "a file over the limit is shown as code 3"
    );
}

#[test]
fn pl2_a_zero_address_is_shown_as_too_large() {
    let p = page();
    assert!(
        p.contains("if(p===0){show(3,null);return;}"),
        "a zero input address is shown as code 3"
    );
}
