//! The transparency service's identity from `ENTROPA_PROBE_KEY`: unset means a fresh identity (the documented first-boot
//! case); set, it must be a valid key or the service refuses to start. It never falls back to a fresh identity when the
//! variable is set, because that would silently change the signer key that customers check checkpoints against.
use entropa_core::pqc::Probe;

/// `None` for unset (the caller makes a fresh identity); the key when the value is valid; an error, naming the variable but
/// never its value, when it is set but not a valid key (an empty or blank value included).
pub fn identity_from_env(value: Option<&str>) -> Result<Option<Probe>, String> {
    let Some(v) = value else {
        return Ok(None);
    };
    Probe::from_signing_key_hex(v.trim())
        .map(Some)
        .ok_or_else(|| {
            "ENTROPA_PROBE_KEY is set but is not a valid key: refusing to start".to_string()
        })
}
