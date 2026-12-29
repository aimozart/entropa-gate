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

    use proptest::prelude::*;

    const GOLDEN: &str = include_str!("../../explorer/tests/golden/bundle_seed1_n5.json");

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Bundle {
        Good,
        /// One record less: it reads, and does not verify.
        Tampered,
        NotJson,
        NotText,
        Empty,
        TooLarge,
    }
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Pin {
        Right,
        Another,
        Short,
        /// The right one with more after it, up to a length over the buffer's.
        Longer(usize),
        NotText,
        Empty,
    }
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Pins {
        Good,
        OtherJson,
        NotText,
        Empty,
        TooLarge,
    }
    #[derive(Debug, Clone)]
    enum Call {
        Input(Bundle),
        Pin(Pin),
        Pins(Pins),
        Verify,
        VerifyPinned,
        VerifyWitnessed,
    }

    fn call() -> impl Strategy<Value = Call> {
        let bundle = prop_oneof![
            4 => Just(Bundle::Good),
            2 => Just(Bundle::Tampered),
            1 => Just(Bundle::NotJson),
            1 => Just(Bundle::NotText),
            1 => Just(Bundle::Empty),
            1 => Just(Bundle::TooLarge),
        ];
        let pin = prop_oneof![
            4 => Just(Pin::Right),
            1 => Just(Pin::Another),
            1 => Just(Pin::Short),
            1 => (17usize..200).prop_map(Pin::Longer),
            1 => Just(Pin::NotText),
            1 => Just(Pin::Empty),
        ];
        let pins = prop_oneof![
            4 => Just(Pins::Good),
            1 => Just(Pins::OtherJson),
            1 => Just(Pins::NotText),
            1 => Just(Pins::Empty),
            1 => Just(Pins::TooLarge),
        ];
        prop_oneof![
            2 => bundle.prop_map(Call::Input),
            2 => pin.prop_map(Call::Pin),
            2 => pins.prop_map(Call::Pins),
            1 => Just(Call::Verify),
            1 => Just(Call::VerifyPinned),
            2 => Just(Call::VerifyWitnessed),
        ]
    }

    /// What the page does: reserve, and write only when there is an address.
    fn put(
        reserve: extern "C" fn(usize) -> usize,
        buffer: &'static std::thread::LocalKey<RefCell<Vec<u8>>>,
        bytes: &[u8],
    ) {
        if reserve(bytes.len()) != 0 {
            buffer.with(|b| {
                let mut b = b.borrow_mut();
                assert!(
                    b.iter().all(|x| *x == 0),
                    "an earlier input was left in the buffer"
                );
                let n = b.len().min(bytes.len());
                b[..n].copy_from_slice(&bytes[..n]);
            });
        }
    }
    fn bundle_bytes(b: Bundle) -> Vec<u8> {
        match b {
            Bundle::Good => GOLDEN.into(),
            Bundle::Tampered => {
                let mut v: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
                for k in ["records", "receipts"] {
                    v[k].as_array_mut().unwrap().pop();
                }
                v.to_string().into()
            }
            Bundle::NotJson => b"{\"marker-in-the-input\"".to_vec(),
            Bundle::NotText => vec![0xff; 9],
            Bundle::Empty => Vec::new(),
            Bundle::TooLarge => vec![b' '; MAX_BUNDLE_BYTES + 1],
        }
    }
    fn pin_bytes(p: Pin, right: &str) -> Vec<u8> {
        match p {
            Pin::Right => right.into(),
            Pin::Another => "0123456789abcdef".into(),
            Pin::Short => right[..15].into(),
            Pin::Longer(n) => right.bytes().cycle().take(n).collect(),
            Pin::NotText => vec![0xff; 16],
            Pin::Empty => Vec::new(),
        }
    }
    fn pins_bytes(p: Pins) -> Vec<u8> {
        let key = "ab".repeat(32);
        let id = entropa_witness::log_id_for(&key);
        match p {
            Pins::Good => {
                format!("{{\"witnesses\":[{{\"key_id\":\"{id}\",\"pubkey_hex\":\"{key}\"}}]}}")
                    .into()
            }
            Pins::OtherJson => b"{\"witnesses\":[]}".to_vec(),
            Pins::NotText => vec![0xff; 9],
            Pins::Empty => Vec::new(),
            Pins::TooLarge => vec![b' '; MAX_PINS + 1],
        }
    }
    /// The answers, written out by hand; `pin` and `pins` are none when the call does not use them.
    fn expected(b: Bundle, pin: Option<Pin>, pins: Option<Pins>) -> i32 {
        if b == Bundle::TooLarge {
            return crate::LIMIT;
        }
        let pin_reads = matches!(pin, None | Some(Pin::Right | Pin::Another));
        if !pin_reads || !matches!(pins, None | Some(Pins::Good)) {
            return crate::INVALID;
        }
        match b {
            Bundle::Good if pin == Some(Pin::Another) => crate::VERIFY,
            Bundle::Good => crate::OK,
            Bundle::Tampered => crate::VERIFY,
            _ => crate::INVALID,
        }
    }

    #[test]
    fn ab6_whatever_a_buffer_held_before_only_what_is_written_last_counts() {
        let golden: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
        let right = golden["log"]["fingerprint"].as_str().unwrap();
        let bundles = [
            Bundle::Good,
            Bundle::Tampered,
            Bundle::NotJson,
            Bundle::NotText,
            Bundle::Empty,
            Bundle::TooLarge,
        ];
        let pin = [
            Pin::Right,
            Pin::Another,
            Pin::Short,
            Pin::Longer(200),
            Pin::NotText,
            Pin::Empty,
        ];
        let pins = [
            Pins::Good,
            Pins::OtherJson,
            Pins::NotText,
            Pins::Empty,
            Pins::TooLarge,
        ];
        let check = |b: [Bundle; 2], p: [Pin; 2], w: [Pins; 2]| {
            for i in 0..2 {
                put(input_reserve, &INPUT, &bundle_bytes(b[i]));
                put(pin_reserve, &PIN, &pin_bytes(p[i], right));
                put(pins_reserve, &PINS, &pins_bytes(w[i]));
            }
            let (b1, p1, w1) = (b[1], p[1], w[1]);
            let want = expected(b1, Some(p1), Some(w1));
            assert_eq!(verify_witnessed(), want, "{b:?} {p:?} {w:?}");
            assert_eq!(verify_pinned(), expected(b1, Some(p1), None), "{b:?} {p:?}");
        };
        let (good, ok, valid) = (Bundle::Good, Pin::Right, Pins::Good);
        for x in bundles {
            for y in bundles {
                check([x, y], [ok; 2], [valid; 2]);
            }
        }
        for x in pin {
            for y in pin {
                check([good; 2], [x, y], [valid; 2]);
            }
        }
        for x in pins {
            for y in pins {
                check([good; 2], [ok; 2], [x, y]);
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn ab5_any_order_of_calls_gets_the_verdict_on_what_was_written_last(calls in proptest::collection::vec(call(), 1..14)) {
            let golden: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
            let right = golden["log"]["fingerprint"].as_str().unwrap();
            // each case starts as a fresh page does
            put(input_reserve, &INPUT, b"");
            put(pin_reserve, &PIN, b"");
            put(pins_reserve, &PINS, b"");
            let (mut b, mut p, mut w) = (Bundle::Empty, Pin::Empty, Pins::Empty);
            for c in calls {
                let (code, pin, pins) = match c {
                    Call::Input(x) => { b = x; put(input_reserve, &INPUT, &bundle_bytes(x)); continue; }
                    Call::Pin(x) => { p = x; put(pin_reserve, &PIN, &pin_bytes(x, right)); continue; }
                    Call::Pins(x) => { w = x; put(pins_reserve, &PINS, &pins_bytes(x)); continue; }
                    Call::Verify => (verify(), None, None),
                    Call::VerifyPinned => (verify_pinned(), Some(p), None),
                    Call::VerifyWitnessed => (verify_witnessed(), Some(p), Some(w)),
                };
                prop_assert_eq!(code, expected(b, pin, pins), "{:?} {:?} {:?}", b, pin, pins);
                let text = OUTPUT.with(|o| String::from_utf8(o.borrow().clone())).unwrap();
                prop_assert_eq!(output_len(), text.len());
                let v: serde_json::Value = serde_json::from_str(&text).unwrap();
                prop_assert_eq!(v["code"].as_i64(), Some(i64::from(code)));
                let fields = v.as_object().unwrap().len();
                if code == crate::OK {
                    prop_assert_eq!(v["log_fingerprint"].as_str(), Some(right));
                    prop_assert_eq!(v["pinned"].as_bool(), Some(pin.is_some()));
                    prop_assert_eq!(v["records"].as_u64(), golden["head"]["size"].as_u64());
                    // the one key pinned here signed nothing in this bundle
                    let witnesses = v["witnesses"].clone();
                    let want = pins.map(|_| (serde_json::json!(0), witnesses));
                    let got = v.get("witnesses_pinned").cloned().zip(v.get("witnesses_unknown").cloned());
                    prop_assert_eq!(got, want);
                } else {
                    // a refusal says the code and its reason, and nothing of the input or of an earlier verdict
                    prop_assert_eq!(fields, 2, "{}", text);
                    prop_assert!(!text.contains("marker") && !text.contains(right));
                }
            }
        }
    }
}
