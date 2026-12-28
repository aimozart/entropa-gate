//! The page takes a witness pin file, bounds it before it asks the module for a buffer, and never shows the bundle's own
//! witness count as checked. Reads the page source.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

fn web(name: &str) -> String {
    std::fs::read_to_string(format!("{}/web/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn pw1_the_page_has_an_input_for_a_witness_pin_file() {
    assert!(web("page.template.html").contains(r#"id="pins" type="file""#));
}

#[test]
fn pw2_the_page_bounds_the_pin_file_before_it_reserves() {
    let p = web("page.js");
    let check = p.find("pins.length>262144").expect("the size check");
    let reserve = p.find("pins_reserve(").expect("the reserve");
    assert!(check < reserve);
    assert!(p.contains("verify_witnessed()"));
}

#[test]
fn pw3_the_count_the_bundle_lists_is_named_as_its_own_claim() {
    let p = web("page.js");
    assert!(p.contains("Witness statements claimed by the bundle (not checked against your keys)"));
    assert!(p.contains("Statements from your pinned witnesses"));
    assert!(p.contains("Witnesses not checked: no witness pin file."));
}
