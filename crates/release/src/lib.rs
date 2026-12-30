//! S2 (a stage record (not published)): release supply chain with the tools already on the machine. No network, no clock, no randomness in any output.
use entropa_core::CheckpointSigner;
use std::path::{Path, PathBuf};

/// Why a release step failed (closed list; never echoes file contents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    /// The lock file is not a valid Cargo.lock.
    Lock(String),
    /// The cargo metadata text is not valid.
    Metadata(String),
    /// Two things that must agree do not (SBOM against metadata, manifest against files).
    Mismatch(String),
    /// The manifest or envelope is malformed or too large.
    Manifest(String),
    /// A signature does not verify.
    Signature(String),
    /// A tool or file failed.
    Io(String),
}
impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ReleaseError {}

/// One dependency of the build.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Component {
    /// Crate name.
    pub name: String,
    /// Exact version.
    pub version: String,
    /// Registry or git source (None for a workspace member).
    pub source: Option<String>,
    /// The sha256 recorded in Cargo.lock (None for a workspace member or a git source).
    pub checksum: Option<String>,
}

pub mod opts;

/// SBOM from the lock file.
pub mod sbom {
    use super::{Component, ReleaseError};
    use serde_json::{json, Value};
    use std::collections::BTreeSet;

    const SOURCE_PROP: &str = "cargo:source";

    /// Every `[[package]]` of a Cargo.lock, sorted by name and version.
    pub fn from_lock(lock: &str) -> Result<Vec<Component>, ReleaseError> {
        let bad = |m: &str| ReleaseError::Lock(m.to_string());
        let t: toml::Table = lock.parse().map_err(|_| bad("not valid TOML"))?;
        let pkgs = t
            .get("package")
            .and_then(toml::Value::as_array)
            .ok_or_else(|| bad("no [[package]] entries"))?;
        let mut out = Vec::with_capacity(pkgs.len());
        for p in pkgs {
            let get = |k: &str| p.get(k).and_then(toml::Value::as_str).map(str::to_string);
            out.push(Component {
                name: get("name").ok_or_else(|| bad("a package has no name"))?,
                version: get("version").ok_or_else(|| bad("a package has no version"))?,
                source: get("source"),
                checksum: get("checksum"),
            });
        }
        if out.is_empty() {
            return Err(bad("no [[package]] entries"));
        }
        out.sort();
        Ok(out)
    }

    fn purl(c: &Component) -> String {
        format!("pkg:cargo/{}@{}", c.name, c.version)
    }

    /// A CycloneDX 1.5 JSON document, byte-for-byte deterministic (no timestamp, no random serial).
    pub fn to_cyclonedx(
        components: &[Component],
        product: &str,
        version: &str,
    ) -> Result<String, ReleaseError> {
        let comps: Vec<Value> = components
            .iter()
            .map(|c| {
                let mut o = json!({"type": "library", "name": c.name, "version": c.version, "purl": purl(c)});
                if let Some(h) = &c.checksum {
                    o["hashes"] = json!([{"alg": "SHA-256", "content": h}]);
                }
                if let Some(src) = &c.source {
                    o["properties"] = json!([{"name": SOURCE_PROP, "value": src}]);
                }
                o
            })
            .collect();
        let doc = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": product, "version": version}},
            "components": comps,
        });
        serde_json::to_string(&doc).map_err(|e| ReleaseError::Metadata(e.to_string()))
    }

    /// Read the components back from a CycloneDX document written by `to_cyclonedx`.
    pub fn parse_cyclonedx(json: &str) -> Result<Vec<Component>, ReleaseError> {
        let bad = |m: &str| ReleaseError::Metadata(m.to_string());
        let v: Value = serde_json::from_str(json).map_err(|_| bad("not JSON"))?;
        let arr = v["components"]
            .as_array()
            .ok_or_else(|| bad("no components"))?;
        let mut out = Vec::with_capacity(arr.len());
        for c in arr {
            let text = |k: &str| c[k].as_str().map(str::to_string);
            out.push(Component {
                name: text("name").ok_or_else(|| bad("a component has no name"))?,
                version: text("version").ok_or_else(|| bad("a component has no version"))?,
                source: c["properties"]
                    .as_array()
                    .and_then(|ps| ps.iter().find(|p| p["name"] == SOURCE_PROP))
                    .and_then(|p| p["value"].as_str())
                    .map(str::to_string),
                checksum: c["hashes"][0]["content"].as_str().map(str::to_string),
            });
        }
        out.sort();
        Ok(out)
    }

    /// What a cross-check measured.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CrossReport {
        /// Packages of the metadata that the SBOM covers (all of them, or the check failed).
        pub checked: usize,
        /// SBOM components the metadata does not use (other platforms only: `cargo metadata --offline` cannot resolve them without downloads).
        pub not_in_metadata: usize,
    }

    /// The SBOM must equal the lock file's package list (this is what finds a planted extra or missing component).
    pub fn check_lock(components: &[Component], lock: &str) -> Result<(), ReleaseError> {
        if from_lock(lock)? == components {
            Ok(())
        } else {
            Err(ReleaseError::Mismatch(
                "the sbom is not the lock file's package list".into(),
            ))
        }
    }

    /// Compare the SBOM with `cargo metadata --format-version 1` output (any platform filter): every (name, version, source) of the metadata must be in the SBOM.
    pub fn cross_check(
        components: &[Component],
        metadata_json: &str,
    ) -> Result<CrossReport, ReleaseError> {
        let v: Value = serde_json::from_str(metadata_json)
            .map_err(|_| ReleaseError::Metadata("not JSON".into()))?;
        let pkgs = v["packages"]
            .as_array()
            .ok_or_else(|| ReleaseError::Metadata("no packages".into()))?;
        let key = |n: &str, ver: &str, s: Option<&str>| {
            (n.to_string(), ver.to_string(), s.map(str::to_string))
        };
        let theirs: BTreeSet<_> = pkgs
            .iter()
            .map(|p| {
                key(
                    p["name"].as_str().unwrap_or(""),
                    p["version"].as_str().unwrap_or(""),
                    p["source"].as_str(),
                )
            })
            .collect();
        let ours: BTreeSet<_> = components
            .iter()
            .map(|c| key(&c.name, &c.version, c.source.as_deref()))
            .collect();
        let only_meta = theirs.difference(&ours).count();
        if only_meta == 0 {
            return Ok(CrossReport {
                checked: theirs.len(),
                not_in_metadata: ours.len() - theirs.len(),
            });
        }
        let first = theirs
            .difference(&ours)
            .next()
            .map(|(n, v, _)| format!("{n} {v}"))
            .unwrap_or_default();
        Err(ReleaseError::Mismatch(format!(
            "{only_meta} packages of cargo metadata are not in the sbom (first: {first})"
        )))
    }
}

/// Signed release manifest.
pub mod manifest {
    use super::{CheckpointSigner, ReleaseError};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    /// The largest envelope `verify` reads (bytes).
    pub const MAX_ENVELOPE_BYTES: usize = 1 << 20;
    const SCHEMA: &str = "entropa-release-manifest-1";
    const KIND: &str = "release-manifest";

    /// What a verified manifest says.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Verified {
        /// Product name.
        pub product: String,
        /// Version.
        pub version: String,
        /// Number of artifacts checked.
        pub artifacts: usize,
        /// The signer's short key id.
        pub key_id: String,
        /// The sha256 of the SBOM as the manifest names it, when it names one. The SBOM itself is NOT checked.
        pub sbom_sha256: Option<String>,
    }

    fn sha256_hex(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }
    /// The sha256 (hex) and the length of what `r` gives, read piece by piece.
    pub(crate) fn sha256_read(mut r: impl std::io::Read) -> std::io::Result<(String, u64)> {
        let (mut h, mut n, mut piece) = (Sha256::new(), 0, vec![0; 1 << 16]);
        loop {
            match r.read(&mut piece) {
                Ok(0) => return Ok((hex::encode(h.finalize()), n)),
                Ok(k) => {
                    h.update(&piece[..k]);
                    n += k as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    fn q(s: &str) -> String {
        serde_json::to_string(s).unwrap_or_default()
    }
    fn key_id(pubkey_hex: &str) -> String {
        match hex::decode(pubkey_hex) {
            Ok(b) if !b.is_empty() => hex::encode(&blake3::hash(&b).as_bytes()[..8]),
            _ => String::new(),
        }
    }
    fn name_ok(n: &str) -> bool {
        (1..=128).contains(&n.len())
            && n.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    }

    /// The canonical manifest text: product, version, the artifacts (name, sha256, size; sorted by name) and the sha256 of the SBOM.
    pub fn build(
        product: &str,
        version: &str,
        artifacts: &[(String, Vec<u8>)],
        sbom_json: &str,
    ) -> Result<String, ReleaseError> {
        if !name_ok(product) || version.is_empty() || version.len() > 64 {
            return Err(ReleaseError::Manifest(
                "product or version not acceptable".into(),
            ));
        }
        let mut sorted: Vec<&(String, Vec<u8>)> = artifacts.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        if sorted.windows(2).any(|w| w[0].0 == w[1].0) || sorted.iter().any(|a| !name_ok(&a.0)) {
            return Err(ReleaseError::Manifest(
                "artifact names must be unique and plain".into(),
            ));
        }
        let items: Vec<String> = sorted
            .iter()
            .map(|(n, b)| {
                format!(
                    "{{\"name\":{},\"sha256\":{},\"size\":{}}}",
                    q(n),
                    q(&sha256_hex(b)),
                    b.len()
                )
            })
            .collect();
        Ok(format!(
            "{{\"artifacts\":[{}],\"product\":{},\"sbom_sha256\":{},\"schema\":{},\"version\":{}}}",
            items.join(","),
            q(product),
            q(&sha256_hex(sbom_json.as_bytes())),
            q(SCHEMA),
            q(version)
        ))
    }

    fn digest(manifest: &str) -> [u8; 32] {
        entropa_tokens::digest(KIND, manifest.as_bytes())
    }

    /// Sign a manifest with ML-DSA-65: the envelope JSON holds the manifest text, the algorithm label, the key id and the signature.
    pub fn sign(manifest: &str, signer: &dyn CheckpointSigner) -> Result<String, ReleaseError> {
        let sig = signer
            .try_sign_hex(&digest(manifest))
            .map_err(|e| ReleaseError::Signature(e.to_string()))?;
        Ok(format!(
            "{{\"alg\":{},\"key_id\":{},\"manifest\":{},\"signature\":{}}}",
            q(signer.algorithm()),
            q(&key_id(&signer.pubkey_hex())),
            q(manifest),
            q(&sig)
        ))
    }

    fn mismatch<T>(m: impl Into<String>) -> Result<T, ReleaseError> {
        Err(ReleaseError::Mismatch(m.into()))
    }
    fn bad<T>(m: &str) -> Result<T, ReleaseError> {
        Err(ReleaseError::Manifest(m.to_string()))
    }

    /// One artifact as the signed manifest lists it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Listed {
        /// File name.
        pub name: String,
        /// sha256 of its bytes (hex).
        pub sha256: String,
        /// Its length in bytes.
        pub size: u64,
    }

    /// A manifest whose signature verified; nothing is known of the files yet.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Signed {
        about: Verified,
        listed: Vec<Listed>,
    }
    impl Signed {
        /// The artifacts, each name once. Every given name must be listed, every listed name given, and each given once.
        pub(crate) fn expect(&self, given: &[&str]) -> Result<&[Listed], ReleaseError> {
            let mut given = given.to_vec();
            given.sort_unstable();
            if let Some(w) = given.windows(2).find(|w| w[0] == w[1]) {
                return mismatch(format!("{} is given more than once", w[0]));
            }
            if self.listed.len() != given.len() {
                return mismatch(format!(
                    "{} files listed, {} given",
                    self.listed.len(),
                    given.len()
                ));
            }
            match self
                .listed
                .iter()
                .find(|a| given.binary_search(&a.name.as_str()).is_err())
            {
                Some(a) => mismatch(format!("{} is listed but not given", a.name)),
                None => Ok(&self.listed),
            }
        }
        /// What was verified. Only for a caller that has checked every file of [`Signed::expect`].
        pub(crate) fn into_verified(self) -> Verified {
            self.about
        }
    }
    /// The refusal of a file whose bytes are not the listed ones.
    pub(crate) fn differs(name: &str) -> ReleaseError {
        ReleaseError::Mismatch(format!("{name} does not match the manifest"))
    }

    /// What a clean machine does: check the envelope's signature under `pubkey_hex`, then recompute every file's sha256 and size.
    /// Every given file must be listed and every listed file given. A name may appear once in the manifest and once among the given files.
    pub fn verify(
        envelope: &str,
        pubkey_hex: &str,
        files: &[(String, Vec<u8>)],
    ) -> Result<Verified, ReleaseError> {
        let signed = open(envelope, pubkey_hex)?;
        let given: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        for a in signed.expect(&given)? {
            let same = |b: &[u8]| b.len() as u64 == a.size && sha256_hex(b) == a.sha256;
            if !files.iter().any(|(n, b)| *n == a.name && same(b)) {
                return Err(differs(&a.name));
            }
        }
        Ok(signed.into_verified())
    }

    /// Check the envelope's signature under `pubkey_hex` and read the manifest in it, before any file is looked at.
    pub(crate) fn open(envelope: &str, pubkey_hex: &str) -> Result<Signed, ReleaseError> {
        if envelope.len() > MAX_ENVELOPE_BYTES {
            return bad("envelope too large");
        }
        let env = entropa_witness::strict_json::from_str(envelope)
            .or_else(|_| bad("envelope is not JSON (or has a duplicated key)"))?;
        let Some(obj) = env.as_object() else {
            return bad("envelope must be an object");
        };
        if obj.len() != 4
            || ["alg", "key_id", "manifest", "signature"]
                .iter()
                .any(|k| !obj.contains_key(*k))
        {
            return bad("envelope fields are not exactly alg, key_id, manifest, signature");
        }
        let text = |k: &str| obj[k].as_str().map(str::to_string);
        let (Some(alg), Some(kid), Some(man), Some(sig)) = (
            text("alg"),
            text("key_id"),
            text("manifest"),
            text("signature"),
        ) else {
            return bad("envelope fields must be text");
        };
        let fail = |m: &str| Err(ReleaseError::Signature(m.to_string()));
        if alg != "ML-DSA-65" {
            return fail("unsupported algorithm");
        }
        if kid != key_id(pubkey_hex) || kid.is_empty() {
            return fail("the key id does not match the given key");
        }
        if sig.len() != entropa_tokens::SIG_HEX_LEN
            || !sig.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            || !entropa_core::verify_hex(pubkey_hex, &digest(&man), &sig)
        {
            return fail("the signature does not verify");
        }
        let m: Value = entropa_witness::strict_json::from_str(&man)
            .or_else(|_| bad("manifest is not JSON (or has a duplicated key)"))?;
        if m["schema"] != SCHEMA {
            return bad("unknown manifest schema");
        }
        let (Some(product), Some(version), Some(listed)) = (
            m["product"].as_str(),
            m["version"].as_str(),
            m["artifacts"].as_array(),
        ) else {
            return bad("manifest lacks product, version or artifacts");
        };
        let entry = |a: &Value| {
            Some(Listed {
                name: a["name"].as_str()?.to_string(),
                sha256: a["sha256"].as_str()?.to_string(),
                size: a["size"].as_u64()?,
            })
        };
        let Some(listed) = listed.iter().map(entry).collect::<Option<Vec<_>>>() else {
            return bad("an artifact entry is malformed");
        };
        // each name once here and among the given files: with a repeat, an equal count would not mean that every given file is listed
        let mut names: Vec<&str> = listed.iter().map(|a| a.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return bad("the manifest lists an artifact more than once");
        }
        Ok(Signed {
            about: Verified {
                product: product.to_string(),
                version: version.to_string(),
                artifacts: listed.len(),
                key_id: kid,
                sbom_sha256: m["sbom_sha256"]
                    .as_str()
                    .filter(|h| {
                        h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                    })
                    .map(String::from),
            },
            listed,
        })
    }
}

/// The installed `minisign` for outside verifiers.
pub mod minisign {
    use super::{Path, PathBuf, ReleaseError};
    use std::process::{Command, Stdio};

    fn run(args: &[&std::ffi::OsStr]) -> Result<(), ReleaseError> {
        let o = Command::new("minisign")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|_| ReleaseError::Io("minisign cannot be started".into()))?;
        if o.status.success() {
            Ok(())
        } else {
            Err(ReleaseError::Signature("minisign refused".into()))
        }
    }

    /// Sign `file` with the (password-less) secret key file; returns the path of the `.minisig` written next to it.
    pub fn sign(file: &Path, secret_key: &Path) -> Result<PathBuf, ReleaseError> {
        run(&[
            "-S".as_ref(),
            "-s".as_ref(),
            secret_key.as_os_str(),
            "-m".as_ref(),
            file.as_os_str(),
        ])?;
        let mut p = file.as_os_str().to_owned();
        p.push(".minisig");
        Ok(PathBuf::from(p))
    }
    /// Verify `file` (with its `.minisig` next to it) under the public key file.
    pub fn verify(file: &Path, public_key: &Path) -> Result<(), ReleaseError> {
        run(&[
            "-V".as_ref(),
            "-p".as_ref(),
            public_key.as_os_str(),
            "-m".as_ref(),
            file.as_os_str(),
        ])
    }
}

/// The command line (S2e, a stage record (not published)): `keygen`, `sbom`, `sign`, `verify`.
pub mod cli {
    use super::{manifest, opts, sbom};
    use entropa_core::Probe;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};

    const MAX_FILES: usize = 1000;
    const MAX_FILE_BYTES: u64 = 256 << 20;
    const MAX_SBOM_BYTES: u64 = 64 << 20;
    const USAGE: &str = "usage: entropa-release keygen --out FILE | sbom --lock FILE --product P --version V --out FILE | sign --dir DIR --product P --version V --sbom FILE --key FILE --out FILE | verify --dir DIR --manifest FILE --pubkey HEX";

    /// The options of `command`, each once; `None` for a command there is not.
    fn options(command: &str) -> Option<&'static [&'static str]> {
        Some(match command {
            "keygen" => &["--out"],
            "sbom" => &["--lock", "--product", "--version", "--out"],
            "sign" => &[
                "--dir",
                "--product",
                "--version",
                "--sbom",
                "--key",
                "--out",
            ],
            "verify" => &["--dir", "--manifest", "--pubkey"],
            _ => return None,
        })
    }
    /// The key id of a public key (hex), as printed by `keygen` (shared with entropa-check).
    pub fn key_id(pubkey_hex: &str) -> String {
        hex::decode(pubkey_hex)
            .map(|b| hex::encode(&blake3::hash(&b).as_bytes()[..8]))
            .unwrap_or_default()
    }
    /// Unix: private files are created 0600, others 0644.
    #[cfg(unix)]
    fn file_mode(o: &mut std::fs::OpenOptions, private: bool) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if private { 0o600 } else { 0o644 });
        Ok(())
    }
    /// Other platforms: no owner-only file yet, so a private file (a key) is not written (fail closed); other files use the defaults.
    #[cfg(not(unix))]
    fn file_mode(_o: &mut std::fs::OpenOptions, private: bool) -> Result<(), String> {
        if private {
            Err("private files (keys) are not supported on this platform yet".into())
        } else {
            Ok(())
        }
    }
    /// Unix: a key file is private when neither group nor others may read or write it.
    #[cfg(unix)]
    fn key_file_private(md: &std::fs::Metadata) -> bool {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o077 == 0
    }
    /// Other platforms have no owner-only check here yet, so no key file is accepted (fail closed).
    #[cfg(not(unix))]
    fn key_file_private(_md: &std::fs::Metadata) -> bool {
        false
    }
    /// Create `path` (mode 0600 when `private`), refusing to overwrite.
    fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        file_mode(&mut o, private)?;
        let mut f = o.open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                "the output file exists; refusing to overwrite".to_string()
            } else {
                "cannot create the output file".to_string()
            }
        })?;
        f.write_all(bytes)
            .map_err(|_| "cannot write the output file".to_string())
    }
    fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
        let f = entropa_core::key_read::open_regular(path)
            .map_err(|_| "cannot open an input file".to_string())?;
        let mut b = Vec::new();
        f.take(cap + 1)
            .read_to_end(&mut b)
            .map_err(|_| "cannot read an input file".to_string())?;
        if b.len() as u64 > cap {
            return Err("an input file is too large".into());
        }
        Ok(b)
    }
    /// Every regular file of `dir` (no subdirectories), sorted by name, with its bytes: for `sign`, on the operator's own directory.
    fn list(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
        let read =
            |(name, path): (String, PathBuf)| Ok((name, read_capped(&path, MAX_FILE_BYTES)?));
        names(dir, None)?.into_iter().map(read).collect()
    }
    /// What is signed must not say something else than the folder: its VERSION file, when there is one, holds the version given, and
    /// the SBOM is a JSON object that names its format. Whether the SBOM is complete is not looked at.
    fn signs_what_is_there(
        version: &str,
        files: &[(String, Vec<u8>)],
        sbom: &str,
    ) -> Result<(), String> {
        if let Some((_, there)) = files.iter().find(|(n, _)| n == "VERSION") {
            if there.strip_suffix(b"\n").unwrap_or(there) != version.as_bytes() {
                return Err(format!(
                    "the VERSION file in the folder does not say {version}; nothing was signed"
                ));
            }
        }
        let v: Option<serde_json::Value> = serde_json::from_str(sbom).ok();
        if v.is_none_or(|v| v["bomFormat"] != "CycloneDX") {
            return Err(
                "the sbom is not a JSON object with bomFormat CycloneDX; nothing was signed".into(),
            );
        }
        Ok(())
    }
    /// The files of a directory somebody else may have made, against the signed manifest: a file is opened only when it is listed, read
    /// only when it has the listed size, and never held in memory as a whole.
    fn check_files(dir: &Path, manifest: &Path, signed: &manifest::Signed) -> Result<(), String> {
        let files = names(dir, Some(manifest))?;
        let given: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        for a in signed.expect(&given).map_err(|e| e.to_string())? {
            let differs = || manifest::differs(&a.name).to_string();
            let (_, path) = files
                .iter()
                .find(|(n, _)| *n == a.name)
                .ok_or_else(differs)?;
            let f = entropa_core::key_read::open_regular(path)
                .map_err(|_| "cannot open an input file".to_string())?;
            let md = f
                .metadata()
                .map_err(|_| "cannot read an input file".to_string())?;
            if md.len() != a.size {
                return Err(differs());
            }
            if a.size > MAX_FILE_BYTES {
                return Err("an input file is too large".into());
            }
            // one byte more than listed is enough to see that it grew
            let (sha256, size) = manifest::sha256_read(f.take(a.size + 1))
                .map_err(|_| "cannot read an input file".to_string())?;
            if size != a.size || sha256 != a.sha256 {
                return Err(differs());
            }
        }
        Ok(())
    }
    /// The name and path of every regular file of `dir` (no subdirectories), sorted by name, except `skip`. No file is opened.
    fn names(dir: &Path, skip: Option<&Path>) -> Result<Vec<(String, PathBuf)>, String> {
        let skip = skip.and_then(|p| std::fs::canonicalize(p).ok());
        let rd =
            std::fs::read_dir(dir).map_err(|_| "cannot read the release directory".to_string())?;
        let mut out = Vec::new();
        for e in rd {
            let e = e.map_err(|_| "cannot read the release directory".to_string())?;
            let path = e.path();
            let md =
                std::fs::symlink_metadata(&path).map_err(|_| "cannot read a file".to_string())?;
            if !md.is_file() {
                return Err(
                    "the release directory may hold only regular files (no subdirectory, no link)"
                        .into(),
                );
            }
            #[cfg(unix)]
            if std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o6000 != 0 {
                return Err(
                    "the release directory may hold no set-user-id or set-group-id file".into(),
                );
            }
            if skip.is_some() && std::fs::canonicalize(&path).ok() == skip {
                continue;
            }
            if out.len() >= MAX_FILES {
                return Err("too many files in the release directory".into());
            }
            let name = e.file_name().to_string_lossy().into_owned();
            out.push((name, path));
        }
        if out.is_empty() {
            return Err("the release directory has no files".into());
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }
    /// Load a signing key file (a 0600 hex seed); shared with entropa-check so one key format serves both tools.
    pub fn load_key(path: &Path) -> Result<Probe, String> {
        use entropa_core::key_read::{read_checked, KeyRead};
        // opened once: checked on the open file and read from it (never checked by path and read again by path)
        let t = match read_checked(path, key_file_private) {
            KeyRead::Text(t) => t,
            KeyRead::Missing => return Err("no key file".into()),
            KeyRead::NotPrivate => {
                return Err(
                    "the key file must not be readable by group or others (permission 0600)".into(),
                )
            }
            KeyRead::NotAFile | KeyRead::Unreadable => {
                return Err("cannot read the key file".into())
            }
        };
        Probe::from_signing_key_hex(t.trim())
            .ok_or_else(|| "the key file is not a valid key".to_string())
    }

    fn keygen(out: &Path) -> Result<String, String> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| "no random source".to_string())?;
        let seed_hex = hex::encode(seed);
        let probe = Probe::from_signing_key_hex(&seed_hex)
            .ok_or_else(|| "key generation failed".to_string())?;
        write_new(out, format!("{seed_hex}\n").as_bytes(), true)?;
        let pk = probe.pubkey_hex();
        Ok(format!("public key: {pk}\nkey id: {}", key_id(&pk)))
    }

    /// Run the command line; returns the exit code (0 ok, 1 refused or failed, 2 usage).
    pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
        let usage = |err: &mut dyn Write| {
            let _ = writeln!(err, "{USAGE}");
            2
        };
        let parsed = args.split_first().and_then(|(command, rest)| {
            let once = options(command)?;
            opts::parse(
                rest,
                &opts::Spec {
                    once,
                    ..opts::Spec::default()
                },
            )
        });
        let Some(given) = parsed else {
            return usage(err);
        };
        let get = |n: &str| given.one(n);
        let result: Result<String, String> = match args.first().map(String::as_str) {
            Some("keygen") => match get("--out") {
                Some(o) => keygen(Path::new(&o)),
                None => return usage(err),
            },
            Some("sbom") => match (
                get("--lock"),
                get("--product"),
                get("--version"),
                get("--out"),
            ) {
                (Some(l), Some(p), Some(v), Some(o)) => (|| {
                    let lock = String::from_utf8(read_capped(Path::new(&l), MAX_SBOM_BYTES)?)
                        .map_err(|_| "the lock file is not UTF-8".to_string())?;
                    let comps = sbom::from_lock(&lock).map_err(|e| e.to_string())?;
                    let text = sbom::to_cyclonedx(&comps, &p, &v).map_err(|e| e.to_string())?;
                    write_new(Path::new(&o), text.as_bytes(), false)?;
                    Ok(format!("sbom components={}", comps.len()))
                })(),
                _ => return usage(err),
            },
            Some("sign") => match (
                get("--dir"),
                get("--product"),
                get("--version"),
                get("--sbom"),
                get("--key"),
                get("--out"),
            ) {
                (Some(d), Some(p), Some(v), Some(sb), Some(k), Some(o)) => (|| {
                    if Path::new(&o).exists() {
                        return Err("the output file exists; refusing to overwrite".to_string());
                    }
                    let probe = load_key(Path::new(&k))?;
                    let files = list(Path::new(&d))?;
                    let sbom_text = String::from_utf8(read_capped(Path::new(&sb), MAX_SBOM_BYTES)?)
                        .map_err(|_| "the sbom is not UTF-8".to_string())?;
                    signs_what_is_there(&v, &files, &sbom_text)?;
                    let m =
                        manifest::build(&p, &v, &files, &sbom_text).map_err(|e| e.to_string())?;
                    let env = manifest::sign(&m, &probe).map_err(|e| e.to_string())?;
                    write_new(Path::new(&o), env.as_bytes(), false)?;
                    Ok(format!(
                        "signed artifacts={} key_id={}",
                        files.len(),
                        key_id(&probe.pubkey_hex())
                    ))
                })(),
                _ => return usage(err),
            },
            Some("verify") => match (get("--dir"), get("--manifest"), get("--pubkey")) {
                (Some(d), Some(m), Some(pk)) => (|| {
                    let env = String::from_utf8(read_capped(
                        Path::new(&m),
                        manifest::MAX_ENVELOPE_BYTES as u64,
                    )?)
                    .map_err(|_| "the manifest is not UTF-8".to_string())?;
                    let signed = manifest::open(&env, &pk).map_err(|e| e.to_string())?;
                    check_files(Path::new(&d), Path::new(&m), &signed)?;
                    let v = signed.into_verified();
                    let sbom = match v.sbom_sha256 {
                        Some(h) => format!("sbom_sha256={h} (the SBOM is not checked)"),
                        None => "(the manifest names no SBOM)".to_string(),
                    };
                    Ok(format!(
                        "OK {} {} artifacts={} key_id={} {sbom}",
                        v.product, v.version, v.artifacts, v.key_id
                    ))
                })(),
                _ => return usage(err),
            },
            _ => return usage(err),
        };
        match result {
            Ok(m) => {
                let _ = writeln!(out, "{m}");
                0
            }
            Err(m) => {
                let _ = writeln!(err, "refused: {m}");
                1
            }
        }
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
            let p = std::env::temp_dir().join(format!(
                "key-private-{}-{}",
                std::process::id(),
                line!()
            ));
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
}
