//! Detector packs (RED: interface only). A pack is a directory holding `manifest.json`, `manifest.sig` and exactly the files the
//! manifest names.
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

/// Verify the pack in `dir` against the pinned public key.
pub fn verify(dir: &Path, key_hex: &str) -> Result<Pack, PackError> {
    let _ = (dir, key_hex);
    Err(PackError::Io)
}

/// Verify `src`, then install it under `data/packs/<name>/<version>/`. `Ok(false)` when the same pack was already installed.
pub fn install(src: &Path, key_hex: &str, data: &Path) -> Result<(Pack, bool), PackError> {
    let _ = (src, key_hex, data);
    Err(PackError::Io)
}

/// Every installed pack: name, version, and the result of a fresh verify of the installed copy.
pub fn list(data: &Path, key_hex: &str) -> Vec<(String, String, Result<Pack, PackError>)> {
    let _ = (data, key_hex);
    Vec::new()
}

/// Load an installed pack for use: verify the installed copy again and check its manifest sha256 against the policy's pin.
pub fn load_installed(
    data: &Path,
    name: &str,
    version: &str,
    pinned_manifest_sha256: &str,
    key_hex: &str,
) -> Result<Pack, PackError> {
    let _ = (data, name, version, pinned_manifest_sha256, key_hex);
    Err(PackError::Io)
}
