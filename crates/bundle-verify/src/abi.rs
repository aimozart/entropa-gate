//! The plain C interface for WebAssembly (no wasm-bindgen, no JavaScript glue). The page calls, in this order: `input_reserve(n)` (returns the address of an n-byte buffer the module owns), writes the bundle there,
//! `verify()` (returns the closed code; or, with an expected log key, `pin_reserve(n)`, the fingerprint written there, and
//! `verify_pinned()`; with a witness pin file as well, `pins_reserve(n)`, the file written there, and `verify_witnessed()`), then reads `output_len()` bytes at `output_ptr()` (a small JSON text). Addresses are only valid until the next call of `input_reserve`.
//! The only unsafe-flagged items are the export attributes; there is no unsafe block.
#![allow(unsafe_code)]
use std::cell::RefCell;

thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static PIN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static PINS: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OVER_LIMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The verdict for an input over the limit, made without the input.
fn too_large() -> (i32, String) {
    (
        crate::LIMIT,
        format!("{{\"code\":{},\"reason\":\"limit\"}}", crate::LIMIT),
    )
}

/// The longest pin kept (a fingerprint is 16 bytes; anything longer is refused as not a fingerprint anyway).
const MAX_PIN: usize = 64;

/// Make the input buffer exactly `n` bytes (zeroed) and return its address. Over the limit nothing is reserved, the
/// address is 0, and the next verify answers "too large" (a huge size never stops the module).
#[no_mangle]
pub extern "C" fn input_reserve(n: usize) -> usize {
    let over = n > entropa_ledger::MAX_BUNDLE_BYTES;
    OVER_LIMIT.with(|o| o.set(over));
    INPUT.with(|b| {
        let mut b = b.borrow_mut();
        b.clear();
        if over {
            b.shrink_to_fit();
            return 0;
        }
        b.resize(n, 0);
        b.as_ptr() as usize
    })
}

/// Verify the bytes in the input buffer; returns the closed code (0 ok, 1 invalid, 2 verify, 3 limit, 4 other) and stores the JSON verdict for `output_ptr`/`output_len`.
#[no_mangle]
pub extern "C" fn verify() -> i32 {
    let (code, json) = if OVER_LIMIT.with(std::cell::Cell::get) {
        too_large()
    } else {
        INPUT.with(|b| crate::verify_bytes(&b.borrow()))
    };
    OUTPUT.with(|o| *o.borrow_mut() = json.into_bytes());
    code
}

/// Make the pin buffer `n` bytes (zeroed, at most 64) and return its address; the page writes the expected log key's
/// fingerprint there before calling `verify_pinned`.
#[no_mangle]
pub extern "C" fn pin_reserve(n: usize) -> usize {
    PIN.with(|b| {
        let mut b = b.borrow_mut();
        b.clear();
        b.resize(n.min(MAX_PIN), 0);
        b.as_ptr() as usize
    })
}

/// As `verify`, and the bundle must be signed by the log key whose fingerprint is in the pin buffer.
#[no_mangle]
pub extern "C" fn verify_pinned() -> i32 {
    let pin = PIN.with(|p| p.borrow().clone());
    let (code, json) = if OVER_LIMIT.with(std::cell::Cell::get) {
        too_large()
    } else {
        INPUT.with(|b| crate::verify_bytes_pinned(&b.borrow(), &pin))
    };
    OUTPUT.with(|o| *o.borrow_mut() = json.into_bytes());
    code
}

/// The longest witness pin file kept.
const MAX_PINS: usize = 256 * 1024;

/// Make the witness pin buffer `n` bytes (zeroed) and return its address. Over the limit nothing is reserved, the address
/// is 0, and the empty buffer is then refused as a pin file.
#[no_mangle]
pub extern "C" fn pins_reserve(n: usize) -> usize {
    PINS.with(|b| {
        let mut b = b.borrow_mut();
        b.clear();
        if n > MAX_PINS {
            b.shrink_to_fit();
            return 0;
        }
        b.resize(n, 0);
        b.as_ptr() as usize
    })
}

/// As `verify_pinned`, and the statements of the witness keys in the pin file buffer are counted.
#[no_mangle]
pub extern "C" fn verify_witnessed() -> i32 {
    let pin = PIN.with(|p| p.borrow().clone());
    let (code, json) = if OVER_LIMIT.with(std::cell::Cell::get) {
        too_large()
    } else {
        INPUT.with(|b| {
            PINS.with(|w| crate::verify_bytes_with_witnesses(&b.borrow(), &pin, &w.borrow()))
        })
    };
    OUTPUT.with(|o| *o.borrow_mut() = json.into_bytes());
    code
}

/// Address of the verdict text.
#[no_mangle]
pub extern "C" fn output_ptr() -> usize {
    OUTPUT.with(|o| o.borrow().as_ptr() as usize)
}

/// Length of the verdict text in bytes.
#[no_mangle]
pub extern "C" fn output_len() -> usize {
    OUTPUT.with(|o| o.borrow().len())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use entropa_ledger::MAX_BUNDLE_BYTES;

    #[test]
    fn ab1_a_size_over_the_limit_reserves_nothing_and_verifies_as_too_large() {
        assert_eq!(
            input_reserve(MAX_BUNDLE_BYTES + 1),
            0,
            "an address for a buffer over the limit"
        );
        assert!(
            INPUT.with(|b| b.borrow().capacity()) <= MAX_BUNDLE_BYTES,
            "a buffer over the limit was kept"
        );
        assert_eq!(verify(), crate::LIMIT);
    }

    /// Run in a child process (a panic inside an exported function aborts the process, as it traps on the page).
    #[test]
    fn ab2_child_any_size_is_answered() {
        if std::env::var_os("ENTROPA_AB2_CHILD").is_none() {
            return;
        }
        for n in [usize::MAX, usize::MAX / 2, isize::MAX as usize] {
            assert_eq!(input_reserve(n), 0, "size {n}");
            assert_eq!(verify(), crate::LIMIT, "size {n}");
        }
    }

    #[test]
    fn ab2_any_size_is_answered_without_stopping_the_module() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "abi::tests::ab2_child_any_size_is_answered",
                "--test-threads=1",
            ])
            .env("ENTROPA_AB2_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "a huge size stopped the module: {}",
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .find(|l| l.contains("panicked") || l.contains("overflow"))
                .unwrap_or("no message")
        );
    }

    #[test]
    fn ab3_a_size_at_the_limit_still_gets_its_buffer() {
        assert_ne!(input_reserve(MAX_BUNDLE_BYTES), 0);
        assert_eq!(INPUT.with(|b| b.borrow().len()), MAX_BUNDLE_BYTES);
        assert_ne!(input_reserve(10), 0);
        assert_eq!(INPUT.with(|b| b.borrow().len()), 10);
        assert_eq!(verify(), crate::INVALID);
    }

    #[test]
    fn ab4_the_witness_pin_buffer_is_bounded() {
        assert_ne!(pins_reserve(10), 0);
        assert_eq!(pins_reserve(MAX_PINS + 1), 0, "a pin file over the limit");
        assert_ne!(input_reserve(2), 0);
        assert_eq!(
            verify_witnessed(),
            crate::INVALID,
            "a refused pin file leaves no witness to check against"
        );
    }
}
