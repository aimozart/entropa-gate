//! Strict JSON for the policy file: a repeated object key is refused. `serde_json` keeps the LAST value of a repeated
//! key, the signature is checked on that value, and a person reading the file sees the earlier one too. A copy of the
//! reader in `entropa-witness`, kept here so that this crate needs no other crate of the workspace;
//! `tests/strict_json_agrees.rs` checks that the two answer alike.

use std::collections::HashSet;

/// Does any object in this (valid) JSON text hold the same key twice?
pub fn has_duplicate_keys(text: &str) -> bool {
    let b = text.as_bytes();
    let mut stack: Vec<Option<HashSet<String>>> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => stack.push(Some(HashSet::new())),
            b'[' => stack.push(None),
            b'}' | b']' => {
                stack.pop();
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                let end = i.min(b.len().saturating_sub(1));
                let mut j = end + 1;
                while j < b.len() && matches!(b[j], b' ' | b'\n' | b'\r' | b'\t') {
                    j += 1;
                }
                if j < b.len() && b[j] == b':' {
                    if let Some(Some(keys)) = stack.last_mut() {
                        let key = serde_json::from_str::<String>(&text[start..=end])
                            .unwrap_or_else(|_| text[start..=end].to_string());
                        if !keys.insert(key) {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Parse JSON text into a value, refusing duplicated keys.
pub fn from_str(text: &str) -> Result<serde_json::Value, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if has_duplicate_keys(text) {
        return Err("duplicated object key".into());
    }
    Ok(v)
}
