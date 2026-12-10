//! Paths as keys: a path relative to some base, written with '/' between its parts on every platform, so a key built from a native
//! path (Windows gives '\') names the same file everywhere. Pure string work; no file system access.
use std::path::Path;

/// The '/' form of a relative path string: every '\' becomes '/'.
pub fn slash_key(rel: &str) -> String {
    rel.replace('\\', "/")
}

/// `path` relative to `base`, in its '/' form; `None` when `path` is not under `base`.
pub fn rel_slash(path: &Path, base: &Path) -> Option<String> {
    path.strip_prefix(base)
        .ok()
        .map(|r| slash_key(&r.to_string_lossy()))
}
