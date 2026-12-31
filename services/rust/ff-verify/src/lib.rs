//! Native FF1 / FF2 / FFM verification for FraudFusion edge components
//! (Round 61) — gateways, edge filters and Rust services verify signed
//! codes offline, without calling the platform.
//!
//!   FF1.<b64url payload>.<b64url sig>   — tickets, units, payees, delegates
//!   FF2.<b64url payload>.<b64url sig>   — rolling live codes (120s window)
//!   FFM.<b64url manifest>.<b64url sig>  — signed gate manifests
//!
//! Trust rules mirror the Python service exactly: unknown key id, revoked
//! keys, signature mismatch and stale FF2 windows all fail closed.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// One tenant public key as served by `GET /v1/keys/public`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationKey {
    pub key_id: String,
    pub public_key: String, // base64url raw Ed25519 public key
    #[serde(default)]
    pub status: Option<String>, // active | retired | revoked
}

/// Decoded FF1/FF2 payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payload {
    pub v: u64,
    pub t: String,
    pub tn: String,
    pub id: String,
    #[serde(default)]
    pub n: Option<String>,
    pub k: String,
    #[serde(default)]
    pub w: Option<i64>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// Decoded FFM manifest body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestPayload {
    pub event_id: String,
    pub issued_at: i64,
    #[serde(default)]
    pub valid: Option<Vec<String>>,
    #[serde(default)]
    pub blocked: Option<Vec<String>>,
}

#[derive(Debug)]
pub enum Verified {
    Code { version: String, payload: Payload },
    Manifest(ManifestPayload),
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("malformed code — not FF1/FF2/FFM")]
    Malformed,
    #[error("unknown signing key")]
    UnknownKey,
    #[error("signing key revoked")]
    RevokedKey,
    #[error("signature does not verify — forged or tampered")]
    BadSignature,
    #[error("stale live code (screenshot?)")]
    StaleLiveCode,
}

fn parse_key(k: &VerificationKey) -> Option<VerifyingKey> {
    let raw = URL_SAFE_NO_PAD.decode(&k.public_key).ok()?;
    let bytes: [u8; 32] = raw.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Verify an FF1/FF2/FFM signed object against the tenant's key set.
pub fn verify(code: &str, keys: &[VerificationKey]) -> Result<Verified, VerifyError> {
    let parts: Vec<&str> = code.split('.').collect();
    if parts.len() != 3 || !matches!(parts[0], "FF1" | "FF2" | "FFM") {
        return Err(VerifyError::Malformed);
    }
    let (version, body, sig_text) = (parts[0], parts[1], parts[2]);
    let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| VerifyError::Malformed)?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_text).map_err(|_| VerifyError::Malformed)?;
    let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| VerifyError::Malformed)?;
    let signature = Signature::from_bytes(&sig_array);

    if version == "FFM" {
        // Manifests carry no key id: try every non-revoked key.
        for k in keys.iter().filter(|k| k.status.as_deref() != Some("revoked")) {
            if let Some(vk) = parse_key(k) {
                if vk.verify_strict(body.as_bytes(), &signature).is_ok() {
                    let m: ManifestPayload = serde_json::from_slice(&raw)
                        .map_err(|_| VerifyError::Malformed)?;
                    return Ok(Verified::Manifest(m));
                }
            }
        }
        return Err(VerifyError::BadSignature);
    }

    let payload: Payload =
        serde_json::from_slice(&raw).map_err(|_| VerifyError::Malformed)?;
    let key = keys
        .iter()
        .find(|k| k.key_id == payload.k)
        .ok_or(VerifyError::UnknownKey)?;
    if key.status.as_deref() == Some("revoked") {
        return Err(VerifyError::RevokedKey);
    }
    let vk = parse_key(key).ok_or(VerifyError::Malformed)?;
    vk.verify_strict(body.as_bytes(), &signature)
        .map_err(|_| VerifyError::BadSignature)?;

    if version == "FF2" {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| VerifyError::Malformed)?
            .as_secs() as i64
            / 120;
        match payload.w {
            Some(w) if (now - w).abs() <= 1 => {}
            _ => return Err(VerifyError::StaleLiveCode),
        }
    }
    Ok(Verified::Code { version: version.to_string(), payload })
}

/// Offline roster check against a verified manifest.
pub fn manifest_verdict(m: &ManifestPayload, entity_id: &str) -> &'static str {
    if m.blocked.as_deref().unwrap_or(&[]).iter().any(|b| b == entity_id) {
        return "blocked";
    }
    if let Some(valid) = &m.valid {
        if !valid.iter().any(|v| v == entity_id) {
            return "not_in_roster";
        }
    }
    "admit"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> (serde_json::Value, Vec<VerificationKey>) {
        let raw = std::fs::read_to_string("../../../sdks/testvectors.json")
            .expect("golden vectors");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let keys = vec![VerificationKey {
            key_id: v["key_id"].as_str().unwrap().into(),
            public_key: v["public_key"].as_str().unwrap().into(),
            status: Some("active".into()),
        }];
        (v, keys)
    }

    #[test]
    fn golden_ticket_code_verifies() {
        let (v, keys) = vectors();
        match verify(v["ticket_code"].as_str().unwrap(), &keys).unwrap() {
            Verified::Code { version, payload } => {
                assert_eq!(version, "FF1");
                assert_eq!(payload.t, "ticket");
                assert_eq!(payload.tn, "acme");
                assert_eq!(payload.id, "tkt_demo1");
                assert_eq!(payload.extra["ev"], "evt-1");
                assert_eq!(payload.extra["p"], 5000);
            }
            _ => panic!("expected code"),
        }
    }

    #[test]
    fn golden_unit_and_payee_verify() {
        let (v, keys) = vectors();
        for f in ["unit_code", "payee_code"] {
            assert!(verify(v[f].as_str().unwrap(), &keys).is_ok(), "{f}");
        }
    }

    #[test]
    fn manifest_verifies_and_roster_works() {
        let (v, keys) = vectors();
        match verify(v["manifest"].as_str().unwrap(), &keys).unwrap() {
            Verified::Manifest(m) => {
                assert_eq!(manifest_verdict(&m, "tkt_demo1"), "admit");
                assert_eq!(manifest_verdict(&m, "tkt_void9"), "blocked");
                assert_eq!(manifest_verdict(&m, "tkt_nope"), "not_in_roster");
            }
            _ => panic!("expected manifest"),
        }
    }

    #[test]
    fn tampered_rejected() {
        let (v, keys) = vectors();
        let err = verify(v["tampered"].as_str().unwrap(), &keys).unwrap_err();
        assert!(matches!(err, VerifyError::BadSignature), "{err}");
    }

    #[test]
    fn revoked_key_rejected() {
        let (v, mut keys) = vectors();
        keys[0].status = Some("revoked".into());
        let err = verify(v["ticket_code"].as_str().unwrap(), &keys).unwrap_err();
        assert!(matches!(err, VerifyError::RevokedKey));
    }

    #[test]
    fn unknown_key_rejected() {
        let (v, mut keys) = vectors();
        keys[0].key_id = "key_other".into();
        let err = verify(v["ticket_code"].as_str().unwrap(), &keys).unwrap_err();
        assert!(matches!(err, VerifyError::UnknownKey));
    }

    #[test]
    fn garbage_rejected() {
        let (_, keys) = vectors();
        for bad in ["", "hello", "FF1.x", "ZZ9.aa.bb"] {
            assert!(verify(bad, &keys).is_err(), "{bad}");
        }
    }
}
