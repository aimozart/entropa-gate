//! Google Cloud KMS client (`PQ_SIGN_ML_DSA_65`) behind the `gcp` feature.
//!
//! The parsing and request pieces are pure and tested against responses recorded from the real service; the
//! network layer is thin. Credentials: on Cloud Run the access token comes from the metadata server; elsewhere
//! (tests, a workstation) it can be supplied in `GCP_ACCESS_TOKEN`. Nothing here reads a key file.

use crate::{KmsClient, KmsError};
use base64::Engine;
use entropa_core::signer::RAW_SIGN_LIMIT_BYTES;
use serde_json::Value;
use std::time::Duration;

/// The public-key format that returns the raw FIPS 204 key.
pub const PUBLIC_KEY_FORMAT: &str = "NIST_PQC";
const API: &str = "https://cloudkms.googleapis.com/v1";

/// Settings parsed from the environment by [`GcpKmsConfig::from_vars`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcpKmsConfig {
    /// Full key-version resource name (`projects/.../cryptoKeys/K/cryptoKeyVersions/N`), from `ENTROPA_GCP_KMS_KEY`.
    pub key_version: String,
    /// Per-request timeout.
    pub timeout: Duration,
}

impl GcpKmsConfig {
    /// Parse settings from a variable lookup (pass `|k| std::env::var(k).ok()`).
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Self, KmsError> {
        let v = get("ENTROPA_GCP_KMS_KEY")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| KmsError("ENTROPA_GCP_KMS_KEY is not set".into()))?;
        let parts: Vec<&str> = v.split('/').collect();
        let shape = parts.len() == 10
            && parts[0] == "projects"
            && parts[2] == "locations"
            && parts[4] == "keyRings"
            && parts[6] == "cryptoKeys"
            && parts[8] == "cryptoKeyVersions"
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
        if !shape {
            return Err(KmsError(
                "ENTROPA_GCP_KMS_KEY must be a full cryptoKeyVersions resource name".into(),
            ));
        }
        Ok(Self {
            key_version: v,
            timeout: Duration::from_secs(10),
        })
    }
}

fn bad(what: &str) -> KmsError {
    KmsError(format!("unexpected {what} response"))
}

fn b64(v: &Value) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(v.as_str()?)
        .ok()
}

/// Parse a `publicKey` response (format [`PUBLIC_KEY_FORMAT`]) into the raw 1,952-byte ML-DSA-65 key.
pub fn parse_public_key_response(body: &str) -> Result<Vec<u8>, KmsError> {
    let v: Value = serde_json::from_str(body).map_err(|_| bad("public key"))?;
    let raw = b64(&v["publicKey"]["data"]).ok_or_else(|| bad("public key"))?;
    if raw.len() != crate::ML_DSA_65_PUBLIC_KEY_BYTES {
        return Err(bad("public key"));
    }
    Ok(raw)
}

/// Parse an `asymmetricSign` response into the raw 3,309-byte ML-DSA-65 signature.
pub fn parse_sign_response(body: &str) -> Result<Vec<u8>, KmsError> {
    let v: Value = serde_json::from_str(body).map_err(|_| bad("signature"))?;
    let sig = b64(&v["signature"]).ok_or_else(|| bad("signature"))?;
    if sig.len() != crate::ML_DSA_65_SIGNATURE_BYTES {
        return Err(bad("signature"));
    }
    Ok(sig)
}

/// The JSON body of an `asymmetricSign` request for a raw message.
pub fn sign_request_body(msg: &[u8]) -> String {
    format!(
        "{{\"data\":\"{}\"}}",
        base64::engine::general_purpose::STANDARD.encode(msg)
    )
}

/// The token a setting gives; one that is set and no text is an error, and no other token is asked for in its place.
fn token_of(set: Option<&std::ffi::OsStr>) -> Result<Option<String>, KmsError> {
    let text = entropa_core::env_text::env_text("GCP_ACCESS_TOKEN", set).map_err(KmsError)?;
    Ok(text
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(String::from))
}

/// An access token for Google Cloud APIs: from `GCP_ACCESS_TOKEN` when set (tests, a workstation), else from the
/// metadata server (Cloud Run). The caller must send it only to Google's own fixed API hosts.
pub fn access_token(timeout: Duration) -> Result<String, KmsError> {
    if let Some(t) = token_of(std::env::var_os("GCP_ACCESS_TOKEN").as_deref())? {
        return Ok(t);
    }
    let r = reqwest::blocking::Client::new()
        .get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
        .header("Metadata-Flavor", "Google")
        .timeout(timeout)
        .send()
        .map_err(|_| KmsError("no credentials: metadata server unreachable".into()))?;
    let v: Value = r.json().map_err(|_| bad("token"))?;
    v["access_token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| bad("token"))
}

/// The network client.
pub struct GcpKmsClient {
    cfg: GcpKmsConfig,
    /// The service's address: always [`API`], but for this crate's own tests.
    api: String,
}

impl GcpKmsClient {
    /// Build from a parsed configuration.
    pub fn new(cfg: GcpKmsConfig) -> Self {
        Self {
            cfg,
            api: API.to_string(),
        }
    }

    fn token(&self) -> Result<String, KmsError> {
        access_token(self.cfg.timeout)
    }

    fn call(&self, req: reqwest::blocking::RequestBuilder) -> Result<String, KmsError> {
        let resp = req
            .bearer_auth(self.token()?)
            .timeout(self.cfg.timeout)
            .send()
            .map_err(|_| KmsError("request to Cloud KMS failed".into()))?;
        let status = resp.status();
        let text = resp.text().map_err(|_| bad("body"))?;
        if !status.is_success() {
            // Google's error status code is safe to show (for example PERMISSION_DENIED); the message is not echoed.
            let code = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["error"]["status"].as_str().map(str::to_string))
                .unwrap_or_default();
            return Err(KmsError(format!(
                "Cloud KMS returned HTTP {} {}",
                status.as_u16(),
                code
            )));
        }
        Ok(text)
    }
}

impl KmsClient for GcpKmsClient {
    fn public_key_raw(&self) -> Result<Vec<u8>, KmsError> {
        let url = format!(
            "{}/{}/publicKey?publicKeyFormat={PUBLIC_KEY_FORMAT}",
            self.api, self.cfg.key_version
        );
        parse_public_key_response(&self.call(reqwest::blocking::Client::new().get(url))?)
    }

    fn sign_raw(&self, msg: &[u8]) -> Result<Vec<u8>, KmsError> {
        if msg.len() > RAW_SIGN_LIMIT_BYTES {
            return Err(KmsError("message exceeds the raw signing limit".into()));
        }
        let url = format!("{}/{}:asymmetricSign", self.api, self.cfg.key_version);
        let req = reqwest::blocking::Client::new()
            .post(url)
            .header("Content-Type", "application/json")
            .body(sign_request_body(msg));
        parse_sign_response(&self.call(req)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loopback::serve;

    const KEY: &str = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
    const PK: &str = include_str!("../tests/vectors/gcp_publickey.json");
    const SIG: &str = include_str!("../tests/vectors/gcp_sign.json");
    const JSON: &str = "application/json";

    fn from(v: &str) -> Result<GcpKmsConfig, KmsError> {
        GcpKmsConfig::from_vars(|k| (k == "ENTROPA_GCP_KMS_KEY").then(|| v.to_string()))
    }
    /// A client that asks `api`; the token is the one of the environment, set here for every test of this file alike.
    fn client(api: String) -> GcpKmsClient {
        std::env::set_var("GCP_ACCESS_TOKEN", " synthetic-token ");
        let mut c = GcpKmsClient::new(from(KEY).unwrap());
        assert_eq!(c.api, "https://cloudkms.googleapis.com/v1");
        c.api = api;
        c
    }

    #[test]
    fn t1_every_part_of_the_key_name_is_checked() {
        assert_eq!(from(&format!(" {KEY} ")).unwrap().key_version, KEY);
        for (what, v) in [
            ("a blank", KEY.replace("/p/", "/p q/")),
            ("a question mark", KEY.replace("/k/", "/k?x=1/")),
            ("a dot", KEY.replace("/r/", "/../")),
            ("an empty part", KEY.replace("/l/", "//")),
            ("one part more", format!("{KEY}/x")),
        ] {
            assert!(from(&v).is_err(), "{what}: {v}");
        }
    }

    #[test]
    fn t2_the_public_key_is_asked_for_with_the_token_and_read() {
        let (at, asked) = serve(vec![("200 OK", JSON, PK.to_string())]);
        let key = client(at).public_key_raw().unwrap();
        assert_eq!(key, parse_public_key_response(PK).unwrap());
        let r = asked.recv().unwrap();
        assert_eq!(
            r.line,
            format!("GET /{KEY}/publicKey?publicKeyFormat=NIST_PQC HTTP/1.1")
        );
        assert!(
            r.head
                .lines()
                .any(|h| h == "authorization: bearer synthetic-token"),
            "{}",
            r.head
        );
    }

    #[test]
    fn t3_a_message_up_to_the_limit_is_sent_and_its_signature_read_and_a_longer_one_is_not_sent() {
        let answer = || ("200 OK", JSON, SIG.to_string());
        let (at, asked) = serve(vec![answer(), answer()]);
        let c = client(at);
        assert!(c.sign_raw(&vec![7; RAW_SIGN_LIMIT_BYTES + 1]).is_err());
        for n in [RAW_SIGN_LIMIT_BYTES, 3] {
            let msg = vec![7u8; n];
            assert_eq!(
                c.sign_raw(&msg).unwrap(),
                parse_sign_response(SIG).unwrap(),
                "{n} bytes"
            );
            let r = asked.recv().unwrap();
            assert_eq!(r.line, format!("POST /{KEY}:asymmetricSign HTTP/1.1"));
            assert_eq!(
                r.body,
                sign_request_body(&msg),
                "the first request asks for {n}"
            );
        }
    }

    #[test]
    fn t4_an_error_answer_is_refused_by_its_status_and_its_text_is_not_repeated() {
        let body = r#"{"error":{"status":"PERMISSION_DENIED","message":"synthetic-detail"}}"#;
        let (at, _asked) = serve(vec![
            ("403 Forbidden", JSON, body.to_string()),
            // a whole key in an error answer is not a key
            ("500 Internal Server Error", JSON, PK.to_string()),
        ]);
        let c = client(at);
        let e = c.public_key_raw().unwrap_err().to_string();
        assert!(e.contains("HTTP 403 PERMISSION_DENIED"), "{e}");
        assert!(!e.contains("synthetic-detail"), "{e}");
        let e = c.public_key_raw().unwrap_err().to_string();
        assert!(e.contains("HTTP 500"), "{e}");
    }

    #[test]
    fn a_token_that_is_not_text_is_an_error() {
        use std::ffi::OsStr;
        assert_eq!(token_of(None).unwrap(), None);
        assert_eq!(token_of(Some(OsStr::new(" "))).unwrap(), None);
        assert_eq!(
            token_of(Some(OsStr::new(" t "))).unwrap().as_deref(),
            Some("t")
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let e = token_of(Some(OsStr::from_bytes(b"\xff"))).unwrap_err();
            assert!(e.0.contains("GCP_ACCESS_TOKEN"), "{e}");
        }
    }
}
