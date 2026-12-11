//! Comparing secrets (tokens, passwords, MACs) in constant time: the time taken does not depend on where the first difference
//! is, so a caller cannot find a secret byte by byte from response times. Lengths are not hidden.
use subtle::ConstantTimeEq;

/// Whether `a` and `b` are the same bytes, compared in constant time for equal lengths.
pub fn secret_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
