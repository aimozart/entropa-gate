//! Comparing secrets (tokens, passwords, MACs) in constant time: the time taken does not depend on where the first difference
//! is, so a caller cannot find a secret byte by byte from response times. Lengths are not hidden.
use subtle::ConstantTimeEq;

/// Whether `a` and `b` are the same bytes, compared in constant time for equal lengths.
pub fn secret_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// A secret read from the environment, if it can be used: unset, empty or blank (only white space) counts as not configured,
/// so every caller refuses instead of matching an empty credential or signing with an empty key. The value is kept as is.
pub fn usable_secret(value: Option<String>) -> Option<String> {
    value.filter(|s| !s.trim().is_empty())
}
