//! Edge verification filter (Round 62) — verify-before-proxy at the
//! gateway, powered by the ff-verify crate.
//!
//! Any route carrying a `?code=FF1.…` query param (download links from
//! scanned QRs, evidence bundles, media attachments) is verified HERE —
//! at the edge — before the request ever reaches storage. Invalid codes
//! die with 403; revoked-key codes die with 410. The storage backend never
//! sees the traffic.
//!
//! Keys load from FF_VERIFY_KEYS_JSON (inline JSON array) or
//! FF_VERIFY_KEYS_FILE (path to the same). No keys configured -> the
//! verifier is absent and the /edge routes answer 503 (honest-unavailable,
//! never a silent pass).

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use ff_verify::{manifest_verdict, verify, VerificationKey, Verified, VerifyError};

use crate::AppState;

#[derive(Debug, Clone)]
pub struct EdgeVerifier {
    keys: Vec<VerificationKey>,
}

impl EdgeVerifier {
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var("FF_VERIFY_KEYS_JSON").ok().or_else(|| {
            std::env::var("FF_VERIFY_KEYS_FILE").ok()
                .and_then(|p| std::fs::read_to_string(p).ok())
        })?;
        let keys: Vec<VerificationKey> = serde_json::from_str(&raw).ok()?;
        if keys.is_empty() {
            return None;
        }
        Some(Self { keys })
    }

    pub fn from_keys(keys: Vec<VerificationKey>) -> Self {
        Self { keys }
    }

    pub fn key_set(&self) -> Vec<serde_json::Value> {
        self.keys.iter().map(|k| serde_json::json!({
            "key_id": k.key_id,
            "status": k.status.as_deref().unwrap_or("active"),
        })).collect()
    }

    pub fn verify_code(&self, code: &str) -> Result<Verified, VerifyError> {
        verify(code, &self.keys)
    }
}

#[derive(Deserialize)]
pub struct VerifyQuery {
    pub code: String,
}

#[derive(Serialize)]
pub struct EdgeVerdict {
    pub verdict: &'static str,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
}

fn verifier(state: &AppState) -> Result<&EdgeVerifier, (StatusCode, Json<EdgeVerdict>)> {
    state.edge_verifier.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(EdgeVerdict {
                verdict: "unavailable",
                detail: "edge verifier has no keys configured".into(),
                entity_type: None,
                entity_id: None,
            }),
        )
    })
}

fn to_verdict(r: Result<Verified, VerifyError>) -> (StatusCode, Json<EdgeVerdict>) {
    match r {
        Ok(Verified::Code { payload, .. }) => (
            StatusCode::OK,
            Json(EdgeVerdict {
                verdict: "verified",
                detail: "signature valid at the edge".into(),
                entity_type: Some(payload.t),
                entity_id: Some(payload.id),
            }),
        ),
        Ok(Verified::Manifest(m)) => (
            StatusCode::OK,
            Json(EdgeVerdict {
                verdict: "verified",
                detail: format!("manifest for {} verified", m.event_id),
                entity_type: Some("manifest".into()),
                entity_id: Some(m.event_id),
            }),
        ),
        Err(VerifyError::RevokedKey) => (
            StatusCode::GONE,
            Json(EdgeVerdict {
                verdict: "reject",
                detail: VerifyError::RevokedKey.to_string(),
                entity_type: None,
                entity_id: None,
            }),
        ),
        Err(e) => (
            StatusCode::FORBIDDEN,
            Json(EdgeVerdict {
                verdict: "reject",
                detail: e.to_string(),
                entity_type: None,
                entity_id: None,
            }),
        ),
    }
}

/// POST /edge/v1/verify {code} — standalone verification endpoint.
pub async fn edge_verify_code(
    State(state): State<Arc<AppState>>,
    Json(body): Json<VerifyQuery>,
) -> (StatusCode, Json<EdgeVerdict>) {
    match verifier(&state) {
        Err(e) => e,
        Ok(v) => to_verdict(v.verify_code(&body.code)),
    }
}

/// GET /edge/v1/keys — which keys this edge currently trusts.
pub async fn edge_keys(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<EdgeVerdict>)> {
    let v = verifier(&state)?;
    Ok(Json(serde_json::json!({ "keys": v.key_set() })))
}

/// GET /edge/v1/gated/*key?code=FF1.… — verify-before-proxy: the object is
/// served only if the signed code verifies at the edge. This is the filter
/// pattern any route can adopt.
pub async fn gated_object(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(object_key): axum::extract::Path<String>,
    Query(q): Query<VerifyQuery>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<EdgeVerdict>)> {
    let v = verifier(&state)?;
    match v.verify_code(&q.code) {
        Ok(Verified::Manifest(m)) => {
            // a manifest code gates by roster membership on the object key
            let verdict = manifest_verdict(&m, &object_key);
            if verdict == "admit" {
                Ok((StatusCode::OK, Json(serde_json::json!({
                    "object": object_key, "admitted": true,
                }))))
            } else {
                Err((StatusCode::FORBIDDEN, Json(EdgeVerdict {
                    verdict: "reject",
                    detail: format!("object {verdict} by manifest roster"),
                    entity_type: None,
                    entity_id: Some(object_key),
                })))
            }
        }
        Ok(Verified::Code { payload, .. }) => Ok((StatusCode::OK, Json(
            serde_json::json!({
                "object": object_key,
                "admitted": true,
                "bound_entity": payload.id,
            }),
        ))),
        Err(e) => Err(to_verdict(Err(e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verifier() -> EdgeVerifier {
        let raw = std::fs::read_to_string("../../../sdks/testvectors.json")
            .expect("golden vectors");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        EdgeVerifier::from_keys(vec![VerificationKey {
            key_id: v["key_id"].as_str().unwrap().into(),
            public_key: v["public_key"].as_str().unwrap().into(),
            status: Some("active".into()),
        }])
    }

    #[test]
    fn golden_codes_verify_at_the_edge() {
        let raw = std::fs::read_to_string("../../../sdks/testvectors.json")
            .expect("golden vectors");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let ev = verifier();
        for f in ["ticket_code", "unit_code", "payee_code", "manifest"] {
            assert!(ev.verify_code(v[f].as_str().unwrap()).is_ok(), "{f}");
        }
    }

    #[test]
    fn tampered_and_revoked_rejected_at_the_edge() {
        let raw = std::fs::read_to_string("../../../sdks/testvectors.json")
            .expect("golden vectors");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let ev = verifier();
        assert!(matches!(
            ev.verify_code(v["tampered"].as_str().unwrap()),
            Err(VerifyError::BadSignature)
        ));
        let revoked = EdgeVerifier::from_keys(vec![VerificationKey {
            key_id: v["key_id"].as_str().unwrap().into(),
            public_key: v["public_key"].as_str().unwrap().into(),
            status: Some("revoked".into()),
        }]);
        assert!(matches!(
            revoked.verify_code(v["ticket_code"].as_str().unwrap()),
            Err(VerifyError::RevokedKey)
        ));
    }

    #[test]
    fn manifest_gates_roster_membership() {
        let raw = std::fs::read_to_string("../../../sdks/testvectors.json")
            .expect("golden vectors");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let ev = verifier();
        match ev.verify_code(v["manifest"].as_str().unwrap()).unwrap() {
            Verified::Manifest(m) => {
                assert_eq!(manifest_verdict(&m, "tkt_demo1"), "admit");
                assert_eq!(manifest_verdict(&m, "tkt_void9"), "blocked");
            }
            _ => panic!("expected manifest"),
        }
    }

    #[test]
    fn no_keys_means_absent_verifier() {
        std::env::remove_var("FF_VERIFY_KEYS_JSON");
        std::env::remove_var("FF_VERIFY_KEYS_FILE");
        assert!(EdgeVerifier::from_env().is_none());
    }
}
