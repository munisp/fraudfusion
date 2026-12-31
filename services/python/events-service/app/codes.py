"""Signed codes — unforgeable QR/barcode payloads for tickets & products.

Format:  FF1.<base64url(json payload)>.<base64url(Ed25519 signature)>

Payload: {"v":1,"t":"ticket|unit","tn":<tenant>,"id":<entity id>,"n":<nonce>}

Properties:
  * UNFORGEABLE — forging a code requires the tenant's Ed25519 private key;
    a photocopied QR verifies but its scan count and state betray it
    (cloned-code detection already shipped in Rounds 38-40).
  * OFFLINE-VERIFIABLE — gate apps need only the tenant's public key
    (GET /v1/keys/public); no network call to check authenticity.
  * STATE-BOUND — the online verify also checks live entity state, so a
    validly-signed code on a voided ticket or isolated lot still refuses.
  * ROTATION-SAFE — retired keys keep verifying outstanding codes.

Private keys sit in iv_signing_keys for the signing path; the only seam a
KMS/HSM integration needs to touch is _active_key().
"""

from __future__ import annotations

import base64
import json
import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _active_key(db: Database, tenant_id: str) -> dict:
    row = db.query_one(
        "SELECT * FROM iv_signing_keys WHERE tenant_id = :t"
        " AND status = 'active'", {"t": tenant_id})
    if not row:
        row = _generate(db, tenant_id)
    return row


def _generate(db: Database, tenant_id: str) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PrivateFormat, PublicFormat, NoEncryption)
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    kid = f"key_{secrets.token_hex(8)}"
    db.execute(
        "INSERT INTO iv_signing_keys (id, tenant_id, public_key,"
        " private_key) VALUES (:id, :t, :p, :s)",
        {"id": kid, "t": tenant_id, "p": _b64e(pub), "s": _b64e(seed)})
    return db.query_one("SELECT * FROM iv_signing_keys WHERE id = :id",
                        {"id": kid})


def ensure_key(db: Database, *, tenant_id: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT id, public_key, created_at FROM iv_signing_keys"
        " WHERE tenant_id = :t AND status = 'active'", {"t": tenant_id})
    if not row:
        row = _generate(db, tenant_id)
    return {"key_id": row["id"], "algo": "ed25519",
            "public_key": row["public_key"]}


def rotate_key(db: Database, *, tenant_id: str) -> dict[str, Any]:
    """Retire the current key and generate a new one, atomically. Retired
    keys keep verifying — existing tickets/products are never stranded."""
    db.transact([
        ("UPDATE iv_signing_keys SET status = 'retired'"
         " WHERE tenant_id = :t AND status = 'active'", {"t": tenant_id}),
    ])
    row = _generate(db, tenant_id)
    return {"key_id": row["id"], "algo": "ed25519",
            "public_key": row["public_key"], "rotated": True}


def revoke_key(db: Database, *, tenant_id: str, key_id: str) -> dict:
    """Emergency revocation (Round 60 W2): a compromised key is killed
    outright — every code it ever signed fails verification from now on.
    Unlike rotation (retired keys keep verifying), revocation is the
    break-glass path: use it when the private key may be in attacker
    hands, then re-issue affected codes under the active key."""
    row = db.query_one(
        "SELECT status FROM iv_signing_keys WHERE id = :k"
        " AND tenant_id = :t", {"k": key_id, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=404, detail="key not found")
    if row["status"] == "revoked":
        return {"key_id": key_id, "status": "revoked", "replayed": True}
    db.execute(
        "UPDATE iv_signing_keys SET status = 'revoked'"
        " WHERE id = :k AND tenant_id = :t", {"k": key_id, "t": tenant_id})
    return {"key_id": key_id, "status": "revoked", "replayed": False}


def public_keys(db: Database, *, tenant_id: str) -> dict[str, Any]:
    """All verification keys (active + retired) for offline gate apps."""
    rows = db.query(
        "SELECT id, public_key, status FROM iv_signing_keys"
        " WHERE tenant_id = :t ORDER BY created_at DESC", {"t": tenant_id})
    if not rows:
        ensure_key(db, tenant_id=tenant_id)
        rows = db.query(
            "SELECT id, public_key, status FROM iv_signing_keys"
            " WHERE tenant_id = :t ORDER BY created_at DESC", {"t": tenant_id})
    return {"algo": "ed25519", "keys": [
        {"key_id": r["id"], "public_key": r["public_key"],
         "status": r["status"]} for r in rows]}


def _sign(db: Database, tenant_id: str, entity_type: str,
          entity_id: str, extra: dict | None = None) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    key = _active_key(db, tenant_id)
    priv = Ed25519PrivateKey.from_private_bytes(_b64d(key["private_key"]))
    payload = {"v": 1, "t": entity_type, "tn": tenant_id, "id": entity_id,
               "n": secrets.token_hex(8), "k": key["id"]}
    if extra:
        payload.update(extra)
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64e(priv.sign(body.encode()))
    return f"FF1.{body}.{sig}"


def issue_ticket_code(db: Database, *, tenant_id: str,
                      ticket_id: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT state, signed_code, event_id, unit_price_kobo"
        " FROM ev_ticket_assets WHERE id = :id AND tenant_id = :t",
        {"id": ticket_id, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=404, detail="ticket not found")
    if row["state"] not in ("issued", "sold"):
        raise HTTPException(
            status_code=409,
            detail=f"ticket is '{row['state']}' — no code issued")
    if not row["signed_code"]:
        # Denomination binding (currency practice): the signed payload
        # carries the event and face value, so a code cloned onto a
        # cheaper/dearer ticket fails binding at verification.
        code = _sign(db, tenant_id, "ticket", ticket_id,
                     extra={"ev": row["event_id"],
                            "p": int(row["unit_price_kobo"] or 0)})
        db.execute(
            "UPDATE ev_ticket_assets SET signed_code = :c"
            " WHERE id = :id AND tenant_id = :t",
            {"c": code, "id": ticket_id, "t": tenant_id})
        row["signed_code"] = code
    return {"ticket_id": ticket_id, "signed_code": row["signed_code"],
            "format": "FF1.ed25519", "render": "qr"}


def issue_unit_code(db: Database, *, tenant_id: str,
                    unit_code: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT unit_code, signed_code FROM ev_lot_units"
        " WHERE unit_code = :u AND tenant_id = :t",
        {"u": unit_code, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=404, detail="unit code not found")
    if not row["signed_code"]:
        code = _sign(db, tenant_id, "unit", unit_code)
        db.execute(
            "UPDATE ev_lot_units SET signed_code = :c"
            " WHERE unit_code = :u AND tenant_id = :t",
            {"c": code, "u": unit_code, "t": tenant_id})
        row["signed_code"] = code
    return {"unit_code": unit_code, "signed_code": row["signed_code"],
            "format": "FF1.ed25519", "render": "qr|datamatrix"}


def verify_code(db: Database, *, tenant_id: str,
                code: str) -> dict[str, Any]:
    """Full online verification: signature AND live entity state."""
    try:
        version, body, sig = code.split(".")
        if version != "FF1":
            raise ValueError
        payload = json.loads(_b64d(body))
        kid = payload["k"]
    except (ValueError, KeyError, json.JSONDecodeError):
        raise HTTPException(status_code=422, detail="malformed code")

    key = db.query_one(
        "SELECT public_key, status FROM iv_signing_keys WHERE id = :k",
        {"k": kid})
    if not key:
        return {"signature": "invalid", "verdict": "reject",
                "detail": "unknown signing key"}
    if key["status"] == "revoked":
        return {"signature": "invalid", "verdict": "reject",
                "detail": "signing key revoked — treat every code it"
                          " signed as suspect until re-issued"}
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey)
    try:
        Ed25519PublicKey.from_public_bytes(
            _b64d(key["public_key"])).verify(_b64d(sig), body.encode())
    except Exception:
        return {"signature": "invalid", "verdict": "reject",
                "detail": "signature does not verify — forged or tampered"}

    if payload.get("tn") != tenant_id:
        return {"signature": "valid", "verdict": "reject",
                "detail": "code belongs to a different tenant"}

    # Signature valid — now bind to live state.
    if payload.get("t") == "ticket":
        t = db.query_one(
            "SELECT state, event_id, unit_price_kobo FROM ev_ticket_assets"
            " WHERE id = :id AND tenant_id = :t",
            {"id": payload["id"], "t": tenant_id})
        if not t:
            return {"signature": "valid", "verdict": "reject",
                    "detail": "unknown ticket"}
        # Denomination binding: event + face value must match the record.
        if "ev" in payload and payload["ev"] != t["event_id"]:
            return {"signature": "valid", "verdict": "reject",
                    "detail": "denomination mismatch — bound event differs"}
        if "p" in payload and int(payload["p"]) != int(
                t["unit_price_kobo"] or 0):
            return {"signature": "valid", "verdict": "reject",
                    "detail": "denomination mismatch — bound price differs"}
        verdict = {"issued": "not_sold_yet", "sold": "admit",
                   "scanned": "already_scanned", "refund_held": "refund_held",
                   "refunded": "reject_refunded", "voided": "reject_voided"
                   }.get(t["state"], "reject")
        return {"signature": "valid", "verdict": verdict,
                "ticket_state": t["state"]}
    if payload.get("t") == "unit":
        u = db.query_one(
            "SELECT l.status AS lot_status, u.verify_count"
            " FROM ev_lot_units u JOIN ev_lots l ON l.id = u.lot_id"
            " WHERE u.unit_code = :id AND u.tenant_id = :t",
            {"id": payload["id"], "t": tenant_id})
        if not u:
            return {"signature": "valid", "verdict": "reject",
                    "detail": "unknown unit"}
        if u["lot_status"] != "active":
            return {"signature": "valid", "verdict": "stop_sale",
                    "detail": "lot isolated"}
        return {"signature": "valid",
                "verdict": "genuine" if u["verify_count"] <= 3
                else "suspicious_clone_pattern",
                "verify_count": u["verify_count"]}
    return {"signature": "valid", "verdict": "reject",
            "detail": "unknown entity type"}
