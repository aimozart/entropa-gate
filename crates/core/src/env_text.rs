//! An environment value as text. `std::env::var(..).ok()` turns a value that is set but is not valid text into "unset", which
//! lets a setting fall back to its default without a word; this refuses it instead. Errors name the variable, never the value.
use std::ffi::OsStr;

/// `None` when unset, the text when it is valid text, an error when it is set but is not valid text.
pub fn env_text<'a>(name: &str, value: Option<&'a OsStr>) -> Result<Option<&'a str>, String> {
    match value {
        None => Ok(None),
        Some(v) => v
            .to_str()
            .map(Some)
            .ok_or_else(|| format!("{name} is set but is not valid text: refusing to start")),
    }
}
