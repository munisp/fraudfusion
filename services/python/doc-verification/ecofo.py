"""Electronic C of O / digital-title validation (Round 33, W16).

Ogun moved Governor's Consent fully online (April 2026) and Lagos is
rolling out blockchain-anchored land titles; Enugu and AGIS issue e-C of Os
with QR codes and digital signatures. A scanned PRINTOUT of an e-title is
just pixels — OCR alone cannot tell a genuine e-title from a forged one.
What CAN be checked cryptographically:

  1. QR payload    — e-titles carry a signed QR whose payload decodes to a
                     structured verification object (title ref, holder,
                     issue date, and a signature or verification URL).
  2. Signature     — where the issuing authority publishes its public key
                     (or the QR embeds a detached signature), the signature
                     must VERIFY against the payload. Forged documents
                     cannot produce a valid signature.
  3. Anchor proof  — blockchain-anchored titles carry a content hash that
                     must recompute from the document bytes AND match the
                     recorded anchor reference.

Honesty discipline (unchanged):
  * no issuer public key configured -> signature check reports
    "unavailable" with the reason (ISSUER_KEYS_PATH env), never skipped
    silently;
  * a title WITHOUT any cryptographic artefact is reported
    "no_crypto_evidence" — OCR-only validation, routed to manual review,
    NEVER auto-rejected (many genuine titles predate e-issuance);
  * unsupported QR payload shapes are reported, not guessed.

Issuer keys: JSON file {issuer_code: {"algorithm": "ed25519"|"rsa",
"public_key_pem": "...", "valid_from": "...", "valid_to": "..."}} at
$ISSUER_KEYS_PATH (default: not configured).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Optional

_KEYS_PATH = os.getenv("ISSUER_KEYS_PATH", "").strip()
_cache: Optional[dict[str, Any]] = None

_SUPPORTED_ALGORITHMS = {"ed25519", "rsa"}


def _load_keys() -> dict[str, Any]:
    global _cache
    if _cache is not None:
        return _cache
    if not _KEYS_PATH:
        _cache = {}
        return _cache
    try:
        with open(_KEYS_PATH, "r", encoding="utf-8") as fh:
            _cache = json.load(fh)
    except (OSError, ValueError):
        _cache = {}
    return _cache


def parse_qr_payload(raw: str) -> dict[str, Any]:
    """Decode an e-title QR payload.

    Supported shapes (conservative, explicit):
      * JSON object: {"iss": issuer_code, "ref": title_ref, "holder": ...,
                      "issued": date, "sig": base64 signature,
                      "anchor": {"chain": ..., "tx": ..., "hash": ...}}
      * Verification URL: https://<issuer-host>/verify/<ref>[?h=<hash>]
    Anything else -> {"status": "unsupported"}.
    """
    text = str(raw or "").strip()
    if not text:
        return {"status": "no_crypto_evidence",
                "reason": "no QR payload supplied"}
    if text.startswith("{"):
        try:
            body = json.loads(text)
        except ValueError:
            return {"status": "unsupported",
                    "reason": "QR payload is malformed JSON"}
        if not isinstance(body, dict) or "iss" not in body or "ref" not in body:
            return {"status": "unsupported",
                    "reason": "QR JSON lacks the required iss/ref fields"}
        return {"status": "parsed", "format": "json", "payload": body}
    if text.startswith("https://") or text.startswith("http://"):
        parts = text.rstrip("/").split("/")
        if "verify" in parts:
            idx = parts.index("verify")
            ref = parts[idx + 1] if len(parts) > idx + 1 else None
            if ref:
                return {"status": "parsed", "format": "verification_url",
                        "payload": {"verification_url": text, "ref": ref}}
        return {"status": "unsupported",
                "reason": "URL payload is not a recognized verification URL"}
    return {"status": "unsupported",
            "reason": "unrecognized QR payload shape"}


def verify_signature(payload: dict[str, Any],
                     issuer_keys: Optional[dict[str, Any]] = None,
                     ) -> dict[str, Any]:
    """Verify a signed QR payload against the issuer's published key.

    The signature covers the canonical JSON of the payload MINUS the sig
    field (sorted keys, compact separators, UTF-8).
    """
    sig_b64 = payload.get("sig")
    if not sig_b64:
        return {"status": "no_signature",
                "reason": "payload carries no signature field"}
    issuer = payload.get("iss")
    keys = issuer_keys if issuer_keys is not None else _load_keys()
    key_entry = (keys or {}).get(str(issuer or ""))
    if not key_entry:
        return {"status": "unavailable",
                "reason": f"no public key configured for issuer '{issuer}' "
                          "(ISSUER_KEYS_PATH) — signature cannot be checked; "
                          "manual verification via the issuer portal required"}
    algorithm = str(key_entry.get("algorithm", "")).lower()
    if algorithm not in _SUPPORTED_ALGORITHMS:
        return {"status": "unavailable",
                "reason": f"unsupported issuer algorithm '{algorithm}'"}

    signing_payload = {k: v for k, v in payload.items() if k != "sig"}
    message = json.dumps(signing_payload, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    try:
        signature = base64.b64decode(sig_b64)
    except (ValueError, TypeError):
        return {"status": "invalid",
                "reason": "signature field is not valid base64"}
    try:
        if algorithm == "ed25519":
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey)
            from cryptography.hazmat.primitives.serialization import (
                load_pem_public_key)
            pub = load_pem_public_key(
                key_entry["public_key_pem"].encode("utf-8"))
            assert isinstance(pub, Ed25519PublicKey)
            pub.verify(signature, message)
        else:  # rsa
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives.serialization import (
                load_pem_public_key)
            pub = load_pem_public_key(
                key_entry["public_key_pem"].encode("utf-8"))
            pub.verify(signature, message, padding.PKCS1v15(),
                       hashes.SHA256())
    except Exception as exc:  # invalid signature OR bad key material
        if "InvalidSignature" in exc.__class__.__name__:
            return {"status": "invalid",
                    "reason": "signature does NOT verify against the "
                              "issuer's published key — the document is "
                              "forged or tampered"}
        return {"status": "unavailable",
                "reason": f"issuer key material unusable "
                          f"({exc.__class__.__name__})"}
    return {"status": "valid", "issuer": issuer, "algorithm": algorithm}


def verify_anchor(payload: dict[str, Any],
                  document_bytes: Optional[bytes] = None,
                  ) -> dict[str, Any]:
    """Verify a blockchain anchor: the recorded content hash must recompute
    from the actual document bytes."""
    anchor = payload.get("anchor")
    if not anchor or not isinstance(anchor, dict):
        return {"status": "no_anchor",
                "reason": "payload carries no blockchain anchor"}
    recorded = str(anchor.get("hash") or "").strip().lower()
    if not recorded:
        return {"status": "invalid",
                "reason": "anchor present but carries no content hash"}
    if document_bytes is None:
        return {"status": "unavailable",
                "reason": "document bytes not supplied — anchor hash cannot "
                          "be recomputed",
                "anchor_ref": {"chain": anchor.get("chain"),
                               "tx": anchor.get("tx")}}
    recomputed = hashlib.sha256(document_bytes).hexdigest().lower()
    if recomputed != recorded:
        return {"status": "invalid",
                "reason": "anchor hash does NOT match the document bytes — "
                          "the content was altered after anchoring",
                "recorded": recorded, "recomputed": recomputed}
    return {"status": "valid", "chain": anchor.get("chain"),
            "tx": anchor.get("tx"), "hash": recorded}


def validate_etitle(qr_payload: Optional[str] = None,
                    document_bytes: Optional[bytes] = None,
                    issuer_keys: Optional[dict[str, Any]] = None,
                    ) -> dict[str, Any]:
    """One-shot e-title validation: parse -> signature -> anchor.

    verdict: cryptographically_valid | forged | manual_review |
             no_crypto_evidence | unavailable
    """
    parsed = parse_qr_payload(qr_payload or "")
    if parsed["status"] == "no_crypto_evidence":
        return {"verdict": "no_crypto_evidence",
                "reason": parsed["reason"],
                "route": "ocr_only_manual_review"}
    if parsed["status"] == "unsupported":
        return {"verdict": "manual_review",
                "reason": parsed["reason"], "parse": parsed}

    body = parsed["payload"]
    sig = verify_signature(body, issuer_keys=issuer_keys) \
        if parsed["format"] == "json" else {"status": "no_signature"}
    anchor = verify_anchor(body, document_bytes)

    if sig["status"] == "invalid" or anchor["status"] == "invalid":
        verdict = "forged"
    elif sig["status"] == "valid" or anchor["status"] == "valid":
        verdict = "cryptographically_valid"
    elif parsed["format"] == "verification_url":
        verdict = "manual_review"
    else:
        verdict = "unavailable"
    return {"verdict": verdict, "parse": parsed,
            "signature": sig, "anchor": anchor}
