//! Detector packs. A pack is a directory holding `manifest.json`, `manifest.sig` and exactly the files the manifest names.
//!
//! `verify` checks, in this order, and stops at the first failure: the signature over the exact manifest bytes with the operator's
//! pinned key; the strict manifest shape; the wire version; every path (relative, plain, inside the pack, never through a link); every
//! file's sha256; each component's licence against a closed allow list and its attribution file; the chain; and that the directory holds
//! nothing the manifest does not list. `install` copies a verified pack into the node's data directory and verifies the copy again; it
//! never overwrites and never deletes. Nothing here uses the network: a pack is fetched by hand and only checked here.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The wire contract version a pack's child program must speak (the detector runtime's frames).
pub const WIRE_VERSION: u32 = 1;

/// Licences a pack component may carry (SPDX ids; expressions are refused).
pub const ALLOWED_LICENSES: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "CC-BY-4.0",
    "CC0-1.0",
    "Unicode-3.0",
];

/// Why a pack was refused: closed codes, never file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackError {
    /// The signature does not verify with the pinned key over the exact manifest bytes.
    BadSignature,
    /// The manifest is not the strict shape.
    BadManifest,
    /// The pack speaks another wire version.
    WireMismatch,
    /// A path leaves the pack directory, is not plain, or goes through a link.
    PathEscape,
    /// A listed file is not there.
    MissingFile,
    /// A listed file does not hash to its manifest entry.
    HashMismatch,
    /// A component licence is not in the allow list.
    LicenseRefused,
    /// A component's attribution file is not there.
    NoAttribution,
    /// The chain is empty, names an unknown component, or has a threshold or band out of range.
    BadChain,
    /// The directory holds something the manifest does not list.
    ExtraFile,
    /// Another pack with the same name and version is installed.
    VersionConflict,
    /// The installed manifest is not the one the policy pins.
    PinMismatch,
    /// No such pack is installed.
    NotInstalled,
    /// Not supported on this platform.
    Unsupported,
    /// An install that did not finish left its `.incoming-*` directory (named by `list`, never deleted).
    IncompleteInstall,
    /// A file could not be read or written.
    Io,
}
impl PackError {
    /// The closed code.
    pub fn as_str(self) -> &'static str {
        match self {
            PackError::BadSignature => "bad_signature",
            PackError::BadManifest => "bad_manifest",
            PackError::WireMismatch => "wire_mismatch",
            PackError::PathEscape => "path_escape",
            PackError::MissingFile => "missing_file",
            PackError::HashMismatch => "hash_mismatch",
            PackError::LicenseRefused => "license_refused",
            PackError::NoAttribution => "no_attribution",
            PackError::BadChain => "bad_chain",
            PackError::ExtraFile => "extra_file",
            PackError::VersionConflict => "version_conflict",
            PackError::PinMismatch => "pin_mismatch",
            PackError::NotInstalled => "not_installed",
            PackError::Unsupported => "unsupported",
            PackError::IncompleteInstall => "incomplete_install",
            PackError::Io => "io",
        }
    }
}

/// One model component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Its id in the chain.
    pub id: String,
    /// Its file, relative to the pack directory.
    pub file: PathBuf,
    /// The file's sha256.
    pub sha256: String,
    /// Its SPDX licence id.
    pub license: String,
}

/// One chain stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// The component it runs.
    pub component: String,
    /// The score at or above which the stage flags.
    pub threshold_milli: u16,
    /// The optional not-sure band (low, high): a score inside it goes to the next stage.
    pub unsure: Option<(u16, u16)>,
}

/// A verified pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    /// The pack directory it was verified in.
    pub dir: PathBuf,
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// sha256 of the exact manifest bytes.
    pub manifest_sha256: String,
    /// The child program, relative to `dir`.
    pub program: PathBuf,
    /// The program's sha256.
    pub program_sha256: String,
    /// The components.
    pub components: Vec<Component>,
    /// The chain.
    pub chain: Vec<Stage>,
}

/// Largest manifest accepted.
const MAX_MANIFEST: u64 = 64 << 10;
/// Largest signature file accepted.
const MAX_SIG: u64 = 16 << 10;
/// Hardware tiers a pack may name.
const HARDWARE: &[&str] = &["cpu", "cpu-avx2", "gpu"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    format: u64,
    name: String,
    version: String,
    wire: u64,
    hardware: String,
    program: RawFile,
    components: Vec<RawComponent>,
    chain: Vec<RawStage>,
    matrix: RawMatrix,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    file: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawComponent {
    id: String,
    file: String,
    sha256: String,
    license: String,
    attribution: String,
    attribution_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStage {
    component: String,
    threshold_milli: u64,
    #[serde(default)]
    unsure: Option<[u64; 2]>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatrix {
    set_sha256: String,
    result_sha256: String,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// A pack name: 1 to 40 of a-z, 0-9 and '-'.
fn good_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
/// A version: three dot-separated decimal numbers.
fn good_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}
/// A plain relative path: 1 to 200 bytes of [A-Za-z0-9._/-], '/'-separated parts that are never empty, "." or "..".
fn plain_rel(s: &str) -> Result<PathBuf, PackError> {
    let ok_chars = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'));
    if s.is_empty() || s.len() > 200 || !ok_chars {
        return Err(PackError::PathEscape);
    }
    if s.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
        return Err(PackError::PathEscape);
    }
    Ok(PathBuf::from(s))
}
/// Walk `rel` inside `dir` without following links: every part before the last a real directory, the last a regular file.
fn check_on_disk(dir: &Path, rel: &Path, missing: PackError) -> Result<(), PackError> {
    let parts: Vec<_> = rel.components().collect();
    let mut at = dir.to_path_buf();
    for (i, c) in parts.iter().enumerate() {
        at.push(c.as_os_str());
        let m = match std::fs::symlink_metadata(&at) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing),
            Err(_) => return Err(PackError::Io),
        };
        if m.file_type().is_symlink() {
            return Err(PackError::PathEscape);
        }
        let last = i + 1 == parts.len();
        if (last && !m.is_file()) || (!last && !m.is_dir()) {
            return Err(PackError::PathEscape);
        }
    }
    Ok(())
}
/// Open the file at `p` once, without following a link at its name and without waiting for a pipe, and check the OPEN file: a regular
/// file, or `PathEscape`. What is read afterwards is this file, whatever the name comes to mean. (A link in a directory above it is
/// followed; [`check_on_disk`] looks for those.)
fn open_plain(p: &Path) -> Result<std::fs::File, PackError> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut o,
        libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    );
    // FILE_FLAG_OPEN_REPARSE_POINT: a link itself is opened, and is then no regular file
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut o, 0x0020_0000);
    let f = o.open(p).map_err(|_| {
        // only to name the refusal: nothing is read by this second look
        match std::fs::symlink_metadata(p) {
            Ok(m) if !m.is_file() => PackError::PathEscape,
            _ => PackError::Io,
        }
    })?;
    match f.metadata() {
        Ok(m) if m.is_file() => Ok(f),
        Ok(_) => Err(PackError::PathEscape),
        Err(_) => Err(PackError::Io),
    }
}
/// All of the plain file at `p` ([`open_plain`]); `None` when it holds more than `cap` bytes, also when it grows meanwhile.
fn read_plain(p: &Path, cap: u64) -> Result<Option<Vec<u8>>, PackError> {
    use std::io::Read;
    let mut bytes = Vec::new();
    open_plain(p)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| PackError::Io)?;
    Ok((bytes.len() as u64 <= cap).then_some(bytes))
}
fn sha256_file(p: &Path) -> Result<String, PackError> {
    let mut f = open_plain(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).map_err(|_| PackError::Io)?;
    Ok(hex::encode(h.finalize()))
}
/// Read a regular file (never through a link) of at most `cap` bytes from the top of `dir`.
fn read_top(dir: &Path, name: &str, cap: u64, err: PackError) -> Result<Vec<u8>, PackError> {
    read_plain(&dir.join(name), cap).ok().flatten().ok_or(err)
}
/// Every entry under `dir` (no link is followed): files as relative '/'-paths, and directories.
fn walk(
    dir: &Path,
    rel: &str,
    files: &mut Vec<String>,
    dirs: &mut Vec<String>,
    other: &mut bool,
) -> Result<(), PackError> {
    for e in std::fs::read_dir(dir).map_err(|_| PackError::Io)? {
        let e = e.map_err(|_| PackError::Io)?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|_| PackError::ExtraFile)?;
        let r = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let t = e.file_type().map_err(|_| PackError::Io)?;
        if t.is_dir() {
            dirs.push(r.clone());
            walk(&e.path(), &r, files, dirs, other)?;
        } else if t.is_file() {
            files.push(r);
        } else {
            *other = true;
        }
    }
    Ok(())
}

/// Verify the pack in `dir` against the pinned public key (hex of the ML-DSA-65 verifying key).
pub fn verify(dir: &Path, key_hex: &str) -> Result<Pack, PackError> {
    // 1, 2: the signature over the exact bytes, before anything in them is read
    let bytes = read_top(dir, "manifest.json", MAX_MANIFEST, PackError::BadSignature)?;
    let sig = read_top(dir, "manifest.sig", MAX_SIG, PackError::BadSignature)?;
    let sig = std::str::from_utf8(&sig)
        .map_err(|_| PackError::BadSignature)?
        .trim();
    if !entropa_core::verify_hex(key_hex, &bytes, sig) {
        return Err(PackError::BadSignature);
    }
    // 3: the strict shape, then the wire version
    let m: RawManifest = serde_json::from_slice(&bytes).map_err(|_| PackError::BadManifest)?;
    let ids: Vec<&str> = m.components.iter().map(|c| c.id.as_str()).collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    let shape_ok = m.format == 1
        && good_name(&m.name)
        && good_version(&m.version)
        && HARDWARE.contains(&m.hardware.as_str())
        && hex64(&m.program.sha256)
        && !m.components.is_empty()
        && unique.len() == ids.len()
        && m.components
            .iter()
            .all(|c| good_name(&c.id) && hex64(&c.sha256) && hex64(&c.attribution_sha256))
        && hex64(&m.matrix.set_sha256)
        && hex64(&m.matrix.result_sha256);
    if !shape_ok {
        return Err(PackError::BadManifest);
    }
    if m.wire != u64::from(WIRE_VERSION) {
        return Err(PackError::WireMismatch);
    }
    // 4: paths are plain and on disk without links
    let program = plain_rel(&m.program.file)?;
    let mut listed: Vec<(PathBuf, &str, PackError)> = vec![(
        program.clone(),
        m.program.sha256.as_str(),
        PackError::MissingFile,
    )];
    for c in &m.components {
        listed.push((
            plain_rel(&c.file)?,
            c.sha256.as_str(),
            PackError::MissingFile,
        ));
        listed.push((
            plain_rel(&c.attribution)?,
            c.attribution_sha256.as_str(),
            PackError::NoAttribution,
        ));
    }
    // one file has one role: the program, a component's model or an attribution; only attributions may share a file (two
    // components under one notice), and then with one hash
    let mut roles: std::collections::BTreeMap<&Path, (&str, bool)> =
        std::collections::BTreeMap::new();
    for (rel, sha, missing) in &listed {
        let attribution = *missing == PackError::NoAttribution;
        if let Some((sha0, attribution0)) = roles.insert(rel.as_path(), (sha, attribution)) {
            if !(attribution && attribution0 && sha0 == *sha) {
                return Err(PackError::BadManifest);
            }
        }
    }
    for (rel, _, missing) in &listed {
        check_on_disk(dir, rel, *missing)?;
    }
    // 5: hashes
    for (rel, want, _) in &listed {
        if sha256_file(&dir.join(rel))? != *want {
            return Err(PackError::HashMismatch);
        }
    }
    // 6: licences (closed list, plain SPDX ids only)
    if !m
        .components
        .iter()
        .all(|c| ALLOWED_LICENSES.contains(&c.license.as_str()))
    {
        return Err(PackError::LicenseRefused);
    }
    // 7: the chain
    let chain_ok = !m.chain.is_empty()
        && m.chain.iter().all(|s| {
            unique.contains(s.component.as_str())
                && s.threshold_milli <= 1000
                && s.unsure.is_none_or(|[lo, hi]| lo < hi && hi <= 1000)
        });
    if !chain_ok {
        return Err(PackError::BadChain);
    }
    // 8: nothing that is not listed
    let mut want_files: BTreeSet<String> =
        ["manifest.json".to_string(), "manifest.sig".to_string()].into();
    let mut want_dirs: BTreeSet<String> = BTreeSet::new();
    for (rel, _, _) in &listed {
        let s = rel.to_string_lossy().into_owned();
        let mut acc = String::new();
        let parts: Vec<&str> = s.split('/').collect();
        for p in &parts[..parts.len() - 1] {
            acc = if acc.is_empty() {
                (*p).to_string()
            } else {
                format!("{acc}/{p}")
            };
            want_dirs.insert(acc.clone());
        }
        want_files.insert(s);
    }
    let (mut files, mut dirs, mut other) = (Vec::new(), Vec::new(), false);
    walk(dir, "", &mut files, &mut dirs, &mut other)?;
    if other
        || files.iter().any(|f| !want_files.contains(f))
        || dirs.iter().any(|d| !want_dirs.contains(d))
    {
        return Err(PackError::ExtraFile);
    }
    let num = |v: u64| u16::try_from(v).unwrap_or(u16::MAX);
    Ok(Pack {
        dir: dir.to_path_buf(),
        name: m.name,
        version: m.version,
        manifest_sha256: hex::encode(Sha256::digest(&bytes)),
        program,
        program_sha256: m.program.sha256,
        components: m
            .components
            .into_iter()
            .map(|c| Component {
                id: c.id,
                file: PathBuf::from(c.file),
                sha256: c.sha256,
                license: c.license,
            })
            .collect(),
        chain: m
            .chain
            .into_iter()
            .map(|s| Stage {
                component: s.component,
                threshold_milli: num(s.threshold_milli),
                unsure: s.unsure.map(|[lo, hi]| (num(lo), num(hi))),
            })
            .collect(),
    })
}

/// Unix: a private directory (0700), made with its parents.
#[cfg(unix)]
fn private_dir(p: &Path) -> Result<(), PackError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|_| PackError::Io)
}
/// Unix: write a new file (never an existing one) with `mode`.
#[cfg(unix)]
fn new_file(p: &Path, bytes: &[u8], mode: u32) -> Result<(), PackError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(p)
        .map_err(|_| PackError::Io)?;
    f.write_all(bytes).map_err(|_| PackError::Io)
}

/// The directory one install copies into before the copy takes the version name.
#[cfg(unix)]
fn incoming_dir(parent: &Path, version: &str) -> PathBuf {
    // the clock alone does not tell two calls apart: threads of one process can read the same value
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    parent.join(format!(
        ".incoming-{version}-{}-{seq}-{nanos}",
        std::process::id()
    ))
}

/// Verify `src`, then install it under `data/packs/<name>/<version>/` (none of those directories may be a link: `path_escape`). `Ok(false)` when the same pack was already installed. Another
/// pack under the same name and version is `version_conflict`: nothing is overwritten. Off Unix it refuses (`unsupported`): the
/// installed files could not be made private.
pub fn install(src: &Path, key_hex: &str, data: &Path) -> Result<(Pack, bool), PackError> {
    install_unix(src, key_hex, data)
}
#[cfg(not(unix))]
fn install_unix(_src: &Path, _key_hex: &str, _data: &Path) -> Result<(Pack, bool), PackError> {
    Err(PackError::Unsupported)
}
#[cfg(unix)]
fn install_unix(src: &Path, key_hex: &str, data: &Path) -> Result<(Pack, bool), PackError> {
    let p = verify(src, key_hex)?;
    no_linked_dirs(data, &p.name, &p.version)?;
    let parent = data.join("packs").join(&p.name);
    let dest = parent.join(&p.version);
    if std::fs::symlink_metadata(&dest).is_ok() {
        return match verify(&dest, key_hex) {
            Ok(q) if q.manifest_sha256 == p.manifest_sha256 => Ok((q, false)),
            _ => Err(PackError::VersionConflict),
        };
    }
    private_dir(&parent)?;
    let tmp = incoming_dir(&parent, &p.version);
    private_dir(&tmp)?;
    // every file is copied from the bytes that are hashed here, and must hash to its verified entry: a source that changes after
    // the verify above is caught while copying, never after the copy is in place
    let copy = |rel: &Path, mode: u32, want: Option<&str>| -> Result<Vec<u8>, PackError> {
        let to = tmp.join(rel);
        if let Some(d) = to.parent() {
            private_dir(d)?;
        }
        let bytes = read_plain(&src.join(rel), u64::MAX)?.ok_or(PackError::Io)?;
        if want.is_some_and(|w| hex::encode(Sha256::digest(&bytes)) != w) {
            return Err(PackError::HashMismatch);
        }
        new_file(&to, &bytes, mode)?;
        Ok(bytes)
    };
    let manifest = copy(Path::new("manifest.json"), 0o600, Some(&p.manifest_sha256))?;
    copy(Path::new("manifest.sig"), 0o600, None)?;
    copy(&p.program, 0o700, Some(&p.program_sha256))?;
    for c in &p.components {
        copy(&c.file, 0o600, Some(&c.sha256))?;
    }
    // the attribution paths and hashes are in the manifest only: read them from the bytes just checked against the verified hash
    let m: RawManifest = serde_json::from_slice(&manifest).map_err(|_| PackError::BadManifest)?;
    for c in &m.components {
        let a = PathBuf::from(&c.attribution);
        if std::fs::symlink_metadata(tmp.join(&a)).is_err() {
            copy(&a, 0o600, Some(&c.attribution_sha256))?;
        }
    }
    // the copy is verified BEFORE it takes the version name; a copy that does not verify stays under its .incoming name
    let installed = verify(&tmp, key_hex)?;
    if installed.manifest_sha256 != p.manifest_sha256 {
        return Err(PackError::HashMismatch);
    }
    // the rename fails if another install made the version directory meanwhile: nothing is overwritten. The same pack there is
    // the same answer as finding it installed at the start
    if std::fs::rename(&tmp, &dest).is_err() {
        no_linked_dirs(data, &p.name, &p.version)?;
        // the version directory is not there, so this was not a lost race: the copy stays, listed as unfinished
        if std::fs::symlink_metadata(&dest).is_err() {
            return Err(PackError::VersionConflict);
        }
        let answer = match verify(&dest, key_hex) {
            Ok(q) if q.manifest_sha256 == p.manifest_sha256 => Ok((q, false)),
            _ => Err(PackError::VersionConflict),
        };
        // another install won: this call's own copy, under the name only this call has, is not wanted
        let _ = std::fs::remove_dir_all(&tmp);
        return answer;
    }
    Ok((
        Pack {
            dir: dest,
            ..installed
        },
        true,
    ))
}

/// The node's pack directories `data/packs`, `data/packs/<name>` and `data/packs/<name>/<version>`: each one that exists must be a
/// real directory, never a link (a link would let files outside the node's private directory be loaded as installed). One that does
/// not exist yet is fine; the walk stops there.
fn no_linked_dirs(data: &Path, name: &str, version: &str) -> Result<(), PackError> {
    let mut at = data.join("packs");
    for next in [Some(name), Some(version), None] {
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(PackError::PathEscape)
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(PackError::Io),
        }
        match next {
            Some(n) => at.push(n),
            None => break,
        }
    }
    Ok(())
}

/// Every installed pack (sorted by name and version): name, version, and the result of a fresh verify of the installed copy.
/// An install that did not finish (a `.incoming-*` directory under a pack name) is listed as `incomplete_install` and never deleted.
/// (An install that loses the version name to another one removes its own copy before it returns.)
pub fn list(data: &Path, key_hex: &str) -> Vec<(String, String, Result<Pack, PackError>)> {
    let packs = data.join("packs");
    let mut out = Vec::new();
    for n in names(&packs) {
        for v in incoming(&packs.join(&n)) {
            out.push((n.clone(), v, Err(PackError::IncompleteInstall)));
        }
        for v in names(&packs.join(&n)) {
            let r = no_linked_dirs(data, &n, &v)
                .and_then(|()| verify(&packs.join(&n).join(&v), key_hex));
            out.push((n.clone(), v, r));
        }
    }
    out
}

/// The `.incoming-*` entries of a directory, sorted; none when it cannot be read.
fn incoming(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .map(|it| {
            it.filter_map(Result::ok)
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with(".incoming-"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The entries of a directory that are not dot entries and are valid UTF-8, sorted; none when it cannot be read.
fn names(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .map(|it| {
            it.filter_map(Result::ok)
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !n.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Find the installed pack whose manifest hashes to `pinned_manifest_sha256` (the policy's pack pin) and verify it again
/// ([`load_installed`]). No installed manifest with that hash: `not_installed`. A manifest that is a link is never read.
pub fn find_installed(
    data: &Path,
    pinned_manifest_sha256: &str,
    key_hex: &str,
) -> Result<Pack, PackError> {
    let packs = data.join("packs");
    for n in names(&packs) {
        for v in names(&packs.join(&n)) {
            let m = packs.join(&n).join(&v).join("manifest.json");
            let Ok(Some(bytes)) = read_plain(&m, MAX_MANIFEST) else {
                continue;
            };
            if hex::encode(Sha256::digest(&bytes)) == pinned_manifest_sha256 {
                return load_installed(data, &n, &v, pinned_manifest_sha256, key_hex);
            }
        }
    }
    Err(PackError::NotInstalled)
}

/// Load an installed pack for use: verify the installed copy again and check its manifest sha256 against the policy's pin.
pub fn load_installed(
    data: &Path,
    name: &str,
    version: &str,
    pinned_manifest_sha256: &str,
    key_hex: &str,
) -> Result<Pack, PackError> {
    if !good_name(name) || !good_version(version) {
        return Err(PackError::PathEscape);
    }
    no_linked_dirs(data, name, version)?;
    let dir = data.join("packs").join(name).join(version);
    if std::fs::symlink_metadata(&dir).is_err() {
        return Err(PackError::NotInstalled);
    }
    let p = verify(&dir, key_hex)?;
    if p.name != name || p.version != version {
        return Err(PackError::BadManifest);
    }
    if p.manifest_sha256 != pinned_manifest_sha256 {
        return Err(PackError::PinMismatch);
    }
    Ok(p)
}

#[cfg(all(test, unix))]
mod incoming_name_tests {
    #![allow(clippy::unwrap_used)]
    use super::incoming_dir;

    /// Installs running in one process may read the same clock value; each still copies into its own directory.
    #[test]
    fn in1_installs_starting_at_the_same_moment_get_different_directories() {
        let start = std::sync::Arc::new(std::sync::Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let start = start.clone();
                std::thread::spawn(move || {
                    (0..3000)
                        .map(|_| {
                            start.wait();
                            incoming_dir(std::path::Path::new("p"), "1.0.0")
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let names: Vec<_> = threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect();
        let distinct: std::collections::BTreeSet<_> = names.iter().collect();
        assert_eq!(names.len() - distinct.len(), 0, "shared directories");
    }
}
