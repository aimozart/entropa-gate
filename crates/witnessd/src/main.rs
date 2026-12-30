//! `entropa-witnessd`: the witness service. Environment: `WITNESS_KEY_FILE` (hex seed of the witness key),
//! `WITNESS_LOGS` or `WITNESS_LOGS_FILE` (JSON: `[{"pubkey_hex":"...","allow_first":true}]`), `WITNESS_STATE_DIR` (default `/data/witness`),
//! `PORT` (default 8080), `BIND` (default 0.0.0.0). The key file must be owner-only (on Unix; off Unix key files are refused),
//! unless `WITNESS_KEY_MOUNT=secret-volume` says it comes from a platform secret volume, whose mode is then not checked (logged
//! at start); any other value of that variable is refused. With the `aws` feature: `ENTROPA_KMS_KEY_ID` (sign with an AWS KMS ML-DSA-65
//! key instead of a key file) and `WITNESS_S3_BUCKET` (+ optional `WITNESS_S3_PREFIX`, `AWS_REGION`) for S3-backed state.
//! A setting that is set and is no valid text stops the start.
//! `WITNESS_REQUIRE_TIME=1` refuses to start with a state store that keeps no checkpoint times.
use entropa_core::Probe;
use entropa_witnessd::{app_with_ledgers, FileStateStore, WitnessConfig};
use serde_json::Value;
use std::path::Path;

fn die(m: &str) -> ! {
    eprintln!("error: {m}");
    std::process::exit(1)
}

/// On Unix: neither group nor others can read the file.
#[cfg(unix)]
fn key_file_private(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 == 0
}

/// Off Unix there is no owner-only access check yet; the file is refused before this matters.
#[cfg(not(unix))]
fn key_file_private(_meta: &std::fs::Metadata) -> bool {
    false
}

fn signer() -> Box<dyn entropa_core::CheckpointSigner + Send + Sync> {
    #[cfg(feature = "aws")]
    // set at all (even as a value that is not text) selects KMS; its config then refuses a bad value
    if std::env::var_os("ENTROPA_KMS_KEY_ID").is_some() {
        use entropa_kms::aws::{AwsKmsClient, AwsKmsConfig};
        use entropa_kms::{KeySpec, KmsSigner};
        let cfg = AwsKmsConfig::from_vars(|k| std::env::var(k).ok())
            .unwrap_or_else(|e| die(&e.to_string()));
        let client = AwsKmsClient::connect(&cfg).unwrap_or_else(|e| die(&e.to_string()));
        let s = KmsSigner::new(client, KeySpec::MlDsa65).unwrap_or_else(|e| die(&e.to_string()));
        return Box::new(s);
    }
    let key_file =
        std::env::var("WITNESS_KEY_FILE").unwrap_or_else(|_| die("WITNESS_KEY_FILE is not set"));
    // read as raw bytes: a value that is not text refuses like any other value, never counting as unset
    let raw_mount = std::env::var_os("WITNESS_KEY_MOUNT");
    let mount = entropa_core::env_text::env_text("WITNESS_KEY_MOUNT", raw_mount.as_deref())
        .and_then(entropa_witnessd::key_mount)
        .unwrap_or_else(|e| die(&e));
    // opened once: the rule is applied to the open file and the key is read from it (never checked by path and read again)
    use entropa_core::key_read::{read_checked, KeyRead};
    let mut decision = None;
    let read = read_checked(std::path::Path::new(&key_file), |meta| {
        let d = entropa_witnessd::key_file_allowed(key_file_private(meta), cfg!(unix), mount);
        let ok = d.is_ok();
        decision = Some(d);
        ok
    });
    match decision {
        Some(Ok(Some(line))) => eprintln!("{line}"),
        Some(Err(e)) => die(&e),
        Some(Ok(None)) | None => {}
    }
    let seed = match read {
        KeyRead::Text(t) => t,
        _ => die("cannot read the witness key"),
    };
    Box::new(
        Probe::from_signing_key_hex(seed.trim())
            .unwrap_or_else(|| die("the witness key is not valid")),
    )
}

/// Every setting of this program, also those only the `aws` feature uses.
const SETTINGS: [&str; 20] = [
    "WITNESS_KEY_FILE",
    "WITNESS_KEY_MOUNT",
    "WITNESS_LOGS",
    "WITNESS_LOGS_FILE",
    "WITNESS_STATE_DIR",
    "WITNESS_S3_BUCKET",
    "WITNESS_S3_PREFIX",
    "WITNESS_S3_ENDPOINT",
    "WITNESS_REQUIRE_TIME",
    "WITNESS_MAX_FUTURE_SECS",
    "WITNESS_HEADER_TIMEOUT_SECS",
    "WITNESS_BODY_TIMEOUT_SECS",
    "WITNESS_MAX_CONNECTIONS",
    "ENTROPA_KMS_KEY_ID",
    "AWS_REGION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "PORT",
    "BIND",
];

/// Ends the program where a setting is set and is no text: read as "not set", it would mean another log list, store, address or limit.
fn settings_are_text() {
    for name in SETTINGS {
        let raw = std::env::var_os(name);
        if let Err(e) = entropa_core::env_text::env_text(name, raw.as_deref()) {
            die(&e);
        }
    }
}

fn main() {
    settings_are_text();
    let signer = signer();
    // The list can be large (a post-quantum public key is about 3.9 KB), more than Lambda's 4 KB environment limit:
    // WITNESS_LOGS_FILE names a JSON file with the same content.
    let logs_json = match std::env::var("WITNESS_LOGS") {
        Ok(v) => v,
        Err(_) => std::env::var("WITNESS_LOGS_FILE")
            .ok()
            .and_then(|p| entropa_core::key_read::read_regular(std::path::Path::new(&p)).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| die("WITNESS_LOGS (or a readable WITNESS_LOGS_FILE) is not set")),
    };
    let v: Value =
        serde_json::from_str(&logs_json).unwrap_or_else(|_| die("WITNESS_LOGS is not JSON"));
    // the v3 ledgers a log key may show: `"v3_ledgers": ["<64 hex>", ..]` beside its pubkey_hex
    let v3_ledgers: Vec<(String, Vec<String>)> = v
        .as_array()
        .unwrap_or_else(|| die("WITNESS_LOGS must be an array"))
        .iter()
        .filter_map(|l| {
            let list = l.get("v3_ledgers")?;
            let ids = list
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .map(|x| x.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                })
                .unwrap_or_else(|| die("v3_ledgers must be an array of ledger ids"));
            let pubkey = l["pubkey_hex"]
                .as_str()
                .unwrap_or_else(|| die("a log needs pubkey_hex"));
            Some((pubkey.to_string(), ids))
        })
        .collect();
    let logs = v
        .as_array()
        .unwrap_or_else(|| die("WITNESS_LOGS must be an array"))
        .iter()
        .map(|l| {
            (
                l["pubkey_hex"]
                    .as_str()
                    .unwrap_or_else(|| die("a log needs pubkey_hex"))
                    .to_string(),
                l["allow_first"].as_bool().unwrap_or(false),
            )
        })
        .collect();
    // read as raw bytes: a value that is not text is refused, never taken as "use the local directory" (checked on every
    // build, so a build without S3 support refuses a bucket it cannot read too)
    let raw_bucket = std::env::var_os("WITNESS_S3_BUCKET");
    let bucket = entropa_core::env_text::env_text("WITNESS_S3_BUCKET", raw_bucket.as_deref())
        .unwrap_or_else(|e| die(&e))
        .map(str::to_string);
    // a build without S3 support never silently ignores a configured bucket (it would keep state in a local directory)
    #[cfg(not(feature = "aws"))]
    if bucket.is_some() {
        die("WITNESS_S3_BUCKET is set but this build has no S3 support (the aws feature)");
    }
    #[cfg(feature = "aws")]
    let router = if let Some(bucket) = bucket {
        let store = entropa_witnessd::s3::S3StateStore::connect(entropa_witnessd::s3::S3Config {
            bucket,
            prefix: std::env::var("WITNESS_S3_PREFIX").unwrap_or_default(),
            region: std::env::var("AWS_REGION").unwrap_or_else(|_| "us-west-2".to_string()),
            endpoint: std::env::var("WITNESS_S3_ENDPOINT")
                .ok()
                .filter(|e| !e.is_empty()),
        })
        .unwrap_or_else(|e| die(&e));
        app_with_ledgers(WitnessConfig { logs }, v3_ledgers, store, signer)
            .unwrap_or_else(|e| die(&e))
    } else {
        let dir =
            std::env::var("WITNESS_STATE_DIR").unwrap_or_else(|_| "/data/witness".to_string());
        let store = FileStateStore::open(Path::new(&dir)).unwrap_or_else(|e| die(&e));
        app_with_ledgers(WitnessConfig { logs }, v3_ledgers, store, signer)
            .unwrap_or_else(|e| die(&e))
    };
    #[cfg(not(feature = "aws"))]
    let router = {
        let dir =
            std::env::var("WITNESS_STATE_DIR").unwrap_or_else(|_| "/data/witness".to_string());
        let store = FileStateStore::open(Path::new(&dir)).unwrap_or_else(|e| die(&e));
        app_with_ledgers(WitnessConfig { logs }, v3_ledgers, store, signer)
            .unwrap_or_else(|e| die(&e))
    };
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8080);
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0".to_string());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|_| die("no runtime"));
    let r = rt.block_on(async move {
        let l = tokio::net::TcpListener::bind((bind.as_str(), port))
            .await
            .map_err(|_| "cannot bind".to_string())?;
        entropa_witnessd::serve(l, router, entropa_witnessd::ServeLimits::from_env()).await
    });
    if r.is_err() {
        die("server stopped");
    }
}
