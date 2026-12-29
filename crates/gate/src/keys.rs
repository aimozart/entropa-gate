//! The client's own signing key: created by `init`, mode 0600 in a 0700 directory, never returned to a caller as bytes. The only function that
//! reads the key file is `load`, which hands back a signer object (it can sign; it cannot be turned back into the seed by this crate).
use crate::{GateError, Res};
use entropa_core::key_read::KeyRead;
use entropa_core::Probe;
use std::path::Path;

fn io<T>(m: &str) -> Res<T> {
    Err(GateError::Io(m.to_string()))
}

/// Create the data directory (0700), the key file (0600) and the ledger store. Refuses to run twice, and where files of a node lie
/// without their key: a new key beside them could not sign or verify what is there. When it fails, the key it made is gone again.
pub fn init(dir: &Path) -> Res<()> {
    let key = dir.join("platinum.key");
    if key.exists() {
        return io("already initialised");
    }
    if let Some(what) = node_without_key(dir) {
        return io(what);
    }
    private_dir(dir)?;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| GateError::Io("no random source".into()))?;
    let mut f = new_private_file(&key)?;
    let made = std::io::Write::write_all(&mut f, format!("{}\n", hex::encode(seed)).as_bytes())
        .map_err(|_| GateError::Io("cannot write the key file".into()))
        .and_then(|()| {
            std::fs::create_dir_all(dir.join("ledger"))
                .map_err(|_| GateError::Io("cannot create the store".into()))
        });
    if made.is_err() {
        // `new_private_file` never opens a file that was there: this one is this call's own, and nothing was signed with it
        let _ = std::fs::remove_file(&key);
    }
    made
}

/// Unix: create the data directory with mode 0700.
#[cfg(unix)]
fn private_dir(dir: &Path) -> Res<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|_| GateError::Io("cannot create the directory".into()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| GateError::Io("cannot make the directory private".into()))
}

/// Other platforms: no owner-only access check yet, so no key directory or key file is created (fail closed).
#[cfg(not(unix))]
fn private_dir(_dir: &Path) -> Res<()> {
    io("key files are not supported on this platform yet (no owner-only access check)")
}

/// Unix: create a new key file with mode 0600 (refuses an existing file).
#[cfg(unix)]
fn new_private_file(path: &Path) -> Res<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| GateError::Io("cannot create the key file".into()))
}

/// Other platforms: no key file is created (fail closed).
#[cfg(not(unix))]
fn new_private_file(_path: &Path) -> Res<std::fs::File> {
    io("key files are not supported on this platform yet (no owner-only access check)")
}

/// Unix: a key file is private when neither group nor others may read or write it (mode & 0o077 == 0).
#[cfg(unix)]
fn key_file_private(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 == 0
}

/// Other platforms have no owner-only check here yet, so no key file is accepted (fail closed).
#[cfg(not(unix))]
fn key_file_private(_meta: &std::fs::Metadata) -> bool {
    false
}

/// What a node keeps beside its key.
const NODE_FILES: [&str; 11] = [
    "ledger",
    "work",
    "approvals",
    "outbox",
    "node.pub",
    "work-trust.json",
    "work-revocations.bin",
    "work-revocations.newest",
    "approvals-directory.json",
    "evidence-ledger",
    "council-ledger",
];

/// What to say where files of a node lie without a key file: in `dir`, or in its subfolder `node`. `None` where no node is in sight.
fn node_without_key(dir: &Path) -> Option<&'static str> {
    let there = |p: &str| dir.join(p).symlink_metadata().is_ok();
    if there("node/platinum.key") || there("node/ledger") {
        Some("no key file here, but there is a node in the subfolder `node` (a restored backup lies there): name that folder")
    } else if NODE_FILES.iter().any(|f| there(f)) {
        Some("no key file, but files of a node are here: put the node's own key file back, or restore a backup")
    } else {
        None
    }
}

/// What to say when `dir` holds no key file. `init` is named only where it would work.
fn no_key_text(dir: &Path) -> &'static str {
    node_without_key(dir).unwrap_or("no key file (run init first)")
}

/// Load the signer from the key file in `dir`. Fails closed: a key file that group or others can read is refused.
pub(crate) fn load(dir: &Path) -> Res<Probe> {
    let p = dir.join("platinum.key");
    // opened once: checked on the open file and read from it (never checked by path and read again by path)
    let seed = match entropa_core::key_read::read_checked(&p, key_file_private) {
        KeyRead::Text(t) => t,
        KeyRead::Missing => return io(no_key_text(dir)),
        KeyRead::NotPrivate => {
            return io("the key file must not be readable by group or others (chmod 600)")
        }
        KeyRead::NotAFile | KeyRead::Unreadable => return io("cannot read the key file"),
    };
    Probe::from_signing_key_hex(seed.trim())
        .ok_or_else(|| GateError::Io("the key file is not a valid key".into()))
}

#[cfg(test)]
mod key_file_private_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::key_file_private;

    /// Unix: owner-only (0600) is private; readable by group or others is not (the same 0o077 test as before).
    #[cfg(unix)]
    #[test]
    fn a_key_file_is_private_only_when_group_and_others_have_no_access() {
        use std::os::unix::fs::PermissionsExt;
        let p =
            std::env::temp_dir().join(format!("key-private-{}-{}", std::process::id(), line!()));
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let private = key_file_private(&std::fs::metadata(&p).unwrap());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let group_readable = key_file_private(&std::fs::metadata(&p).unwrap());
        let _ = std::fs::remove_file(&p);
        assert!(private);
        assert!(!group_readable);
    }

    /// Off Unix there is no owner-only check yet: no key file is accepted (fail closed). Runs on a Windows runner.
    #[cfg(not(unix))]
    #[test]
    fn no_key_file_is_accepted_off_unix() {
        let m = std::fs::metadata(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        assert!(!key_file_private(&m));
    }
}
