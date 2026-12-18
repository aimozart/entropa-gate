//! The writer lease's object store on Cloud Storage, through its JSON API (not through a mounted file system, whose locks
//! do not reach across machines). Three calls: read an object's bytes and generation, upload with `ifGenerationMatch`,
//! delete with `ifGenerationMatch`.
//!
//! The endpoint is fixed (`https://storage.googleapis.com`) and is the only place an access token is sent. The loopback
//! override exists for tests against a stand-in and never sends a token. Redirects are not followed.
use crate::lease::{ObjectStore, StoreError};
use std::sync::OnceLock;
use std::time::Duration;

/// The Cloud Storage JSON API endpoint (the only host a token goes to).
pub const API: &str = "https://storage.googleapis.com";
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OBJECT: u64 = 64 * 1024;

/// A bucket on Cloud Storage (or, for tests, on a loopback stand-in).
pub struct GcsStore {
    base: String,
    bucket: String,
    /// True only for the fixed endpoint: a token is sent there and nowhere else.
    send_token: bool,
    client: OnceLock<Result<reqwest::blocking::Client, String>>,
}

/// Bucket names: 3 to 63 of lower-case letters, digits, '-', '_' and '.', beginning and ending with a letter or digit.
fn good_bucket(b: &str) -> bool {
    let edge = |c: Option<char>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    (3..=63).contains(&b.len())
        && b.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
        && edge(b.chars().next())
        && edge(b.chars().last())
}

/// Percent-encode everything but the unreserved characters, so a '/' in an object name stays part of the name.
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn other(_: impl std::fmt::Debug) -> StoreError {
    StoreError::Other("the cloud storage request failed".to_string())
}

impl GcsStore {
    /// The bucket `bucket` at the fixed Cloud Storage endpoint.
    pub fn new(bucket: &str) -> Result<Self, String> {
        Self::at(API, bucket, true)
    }

    /// The bucket `bucket` on a loopback stand-in at `base` (`http://127.0.0.1:PORT` or `http://localhost:PORT`), for
    /// tests: no token is ever sent to it.
    pub fn loopback(base: &str, bucket: &str) -> Result<Self, String> {
        let rest = base
            .strip_prefix("http://")
            .ok_or_else(|| "the stand-in must be plain http on loopback".to_string())?;
        let (host, port) = rest
            .split_once(':')
            .ok_or_else(|| "the stand-in needs a port".to_string())?;
        let port_ok = !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|p| p > 0);
        if !matches!(host, "127.0.0.1" | "localhost") || !port_ok {
            return Err(
                "the stand-in must be on loopback (127.0.0.1 or localhost) with a port".to_string(),
            );
        }
        Self::at(base, bucket, false)
    }

    fn at(base: &str, bucket: &str, send_token: bool) -> Result<Self, String> {
        if !good_bucket(bucket) {
            return Err("the bucket name is not a valid bucket name".to_string());
        }
        Ok(GcsStore {
            base: base.to_string(),
            bucket: bucket.to_string(),
            send_token,
            client: OnceLock::new(),
        })
    }

    /// The endpoint in use.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// The HTTP client, made on first use (inside a blocking context): no redirects, a short timeout, and no proxy for
    /// the loopback stand-in.
    fn client(&self) -> Result<&reqwest::blocking::Client, StoreError> {
        let made = self.client.get_or_init(|| {
            let b = reqwest::blocking::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(TIMEOUT);
            let b = if self.send_token { b } else { b.no_proxy() };
            b.build().map_err(|_| "no http client".to_string())
        });
        made.as_ref().map_err(|e| StoreError::Other(e.clone()))
    }

    fn send(
        &self,
        req: reqwest::blocking::RequestBuilder,
    ) -> Result<reqwest::blocking::Response, StoreError> {
        let req = if self.send_token {
            let token = entropa_kms::gcp::access_token(TIMEOUT)
                .map_err(|_| StoreError::Other("no credentials for cloud storage".to_string()))?;
            req.bearer_auth(token)
        } else {
            req
        };
        req.send().map_err(other)
    }

    fn object_url(&self, name: &str) -> String {
        format!("{}/storage/v1/b/{}/o/{}", self.base, self.bucket, enc(name))
    }
}

impl ObjectStore for GcsStore {
    fn read(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        let c = self.client()?;
        let r = self.send(c.get(format!("{}?alt=media", self.object_url(name))))?;
        match r.status().as_u16() {
            404 => Ok(None),
            200 => {
                let generation = r
                    .headers()
                    .get("x-goog-generation")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or_else(|| StoreError::Other("no generation in the answer".to_string()))?;
                let mut body = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(r, MAX_OBJECT + 1), &mut body)
                    .map_err(other)?;
                if body.len() as u64 > MAX_OBJECT {
                    return Err(StoreError::Other("the object is too large".to_string()));
                }
                Ok(Some((body, generation)))
            }
            _ => Err(StoreError::Other(
                "the cloud storage read failed".to_string(),
            )),
        }
    }

    fn write_if(&self, name: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError> {
        let c = self.client()?;
        let url = format!(
            "{}/upload/storage/v1/b/{}/o?uploadType=media&name={}&ifGenerationMatch={if_generation}",
            self.base,
            self.bucket,
            enc(name)
        );
        let r = self.send(
            c.post(url)
                .header("content-type", "application/json")
                .body(body.to_vec()),
        )?;
        match r.status().as_u16() {
            412 => Err(StoreError::Precondition),
            200 => {
                // the answer is read under the same cap as an object, never whole
                let mut body = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(r, MAX_OBJECT + 1), &mut body)
                    .map_err(other)?;
                if body.len() as u64 > MAX_OBJECT {
                    return Err(StoreError::Other("the answer is too large".to_string()));
                }
                let v: serde_json::Value = serde_json::from_slice(&body).map_err(other)?;
                v["generation"]
                    .as_str()
                    .and_then(|g| g.parse::<u64>().ok())
                    .ok_or_else(|| StoreError::Other("no generation in the answer".to_string()))
            }
            _ => Err(StoreError::Other(
                "the cloud storage write failed".to_string(),
            )),
        }
    }

    fn delete_if(&self, name: &str, if_generation: u64) -> Result<(), StoreError> {
        let c = self.client()?;
        let r = self.send(c.delete(format!(
            "{}?ifGenerationMatch={if_generation}",
            self.object_url(name)
        )))?;
        match r.status().as_u16() {
            200 | 204 => Ok(()),
            404 | 412 => Err(StoreError::Precondition),
            _ => Err(StoreError::Other(
                "the cloud storage delete failed".to_string(),
            )),
        }
    }
}
