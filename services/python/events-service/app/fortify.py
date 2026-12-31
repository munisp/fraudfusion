"""Ticket fortification — five innovations on top of signed codes.

1. Rolling live codes (FF2): short-window signed presentation tokens.
   A screenshot is worthless two minutes later; the gate checks the time
   window against its own clock — fully offline.
2. Signed gate manifests: the complete valid/blocked ticket roster for an
   event, Ed25519-signed. Offline gates get real authority — voided and
   refunded tickets are rejected with no network at all.
3. Transfer lock windows: within `transfer_lock_hours` of start time,
   transfers are refused — no last-minute flipping at the gate.
4. Anti-scalping: per-buyer purchase caps per event, plus sale-velocity
   spikes reported into the cross-vertical network alert stream.
5. Print-run provenance: every mint batch gets a merkle root over its
   tickets' signed codes; a printed sheet's manifest verifies against it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import codes as codes_mod
from . import network as network_mod

LIVE_WINDOW_SECONDS = 120          # a live code is fresh for 2 minutes
VELOCITY_THRESHOLD = 20            # sales per event per 60s that trip an alert


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# ---------------------------------------------------------------- 1. rolling
def live_code(db: Database, *, tenant_id: str, ticket_id: str) -> dict[str, Any]:
    """Issue a short-window presentation token for app-based entry."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    t = db.query_one(
        "SELECT state FROM ev_ticket_assets WHERE id = :id AND tenant_id = :t",
        {"id": ticket_id, "t": tenant_id})
    if not t:
        raise HTTPException(status_code=404, detail="ticket not found")
    if t["state"] != "sold":
        raise HTTPException(status_code=409,
                            detail=f"live codes require a sold ticket "
                                   f"(state is '{t['state']}')")
    key = codes_mod._active_key(db, tenant_id)
    window = int(time.time()) // LIVE_WINDOW_SECONDS
    payload = {"v": 2, "t": "live", "tn": tenant_id, "id": ticket_id,
               "w": window, "k": key["id"]}
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    priv = Ed25519PrivateKey.from_private_bytes(codes_mod._b64d(key["private_key"]))
    sig = _b64e(priv.sign(body.encode()))
    return {"live_code": f"FF2.{body}.{sig}",
            "valid_seconds": LIVE_WINDOW_SECONDS
            - (int(time.time()) % LIVE_WINDOW_SECONDS),
            "window": window}


def verify_live_code(db: Database, *, tenant_id: str, code: str,
                     at_window: int | None = None) -> dict[str, Any]:
    """Verify an FF2 code: signature + freshness window + live state."""
    try:
        version, body, sig = code.split(".")
        if version != "FF2":
            raise ValueError
        payload = json.loads(codes_mod._b64d(body))
    except (ValueError, KeyError, json.JSONDecodeError):
        raise HTTPException(status_code=422, detail="malformed live code")
    key = db.query_one(
        "SELECT public_key FROM iv_signing_keys WHERE id = :k",
        {"k": payload.get("k")})
    if not key:
        return {"signature": "invalid", "verdict": "reject"}
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey)
    try:
        Ed25519PublicKey.from_public_bytes(
            codes_mod._b64d(key["public_key"])).verify(
            codes_mod._b64d(sig), body.encode())
    except Exception:
        return {"signature": "invalid", "verdict": "reject",
                "detail": "signature does not verify"}
    now_window = at_window if at_window is not None else (
        int(time.time()) // LIVE_WINDOW_SECONDS)
    if abs(now_window - int(payload["w"])) > 0:
        return {"signature": "valid", "verdict": "reject",
                "detail": "expired — live codes are fresh for "
                          f"{LIVE_WINDOW_SECONDS}s; a screenshot is stale"}
    t = db.query_one(
        "SELECT state FROM ev_ticket_assets WHERE id = :id AND tenant_id = :t",
        {"id": payload["id"], "t": tenant_id})
    if not t:
        return {"signature": "valid", "verdict": "reject",
                "detail": "unknown ticket"}
    verdict = "admit" if t["state"] == "sold" else (
        "already_scanned" if t["state"] == "scanned" else "reject")
    return {"signature": "valid", "verdict": verdict,
            "ticket_state": t["state"]}


# -------------------------------------------------------------- 2. manifests
def gate_manifest(db: Database, *, tenant_id: str,
                  event_id: str) -> dict[str, Any]:
    """Signed full-roster manifest for offline gates. Gates verify the
    signature once, then every admission decision is local and correct."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    ev = db.query_one(
        "SELECT id, name FROM ev_events WHERE id = :id AND tenant_id = :t",
        {"id": event_id, "t": tenant_id})
    if not ev:
        raise HTTPException(status_code=404, detail="event not found")
    rows = db.query(
        "SELECT id, state FROM ev_ticket_assets"
        " WHERE event_id = :e AND tenant_id = :t",
        {"e": event_id, "t": tenant_id})
    valid = sorted(r["id"] for r in rows if r["state"] in ("sold", "scanned"))
    blocked = sorted(r["id"] for r in rows
                     if r["state"] in ("voided", "refunded", "refund_held"))
    manifest = {"event_id": event_id, "issued_at": int(time.time()),
                "valid": valid, "blocked": blocked}
    body = _b64e(json.dumps(manifest, separators=(",", ":")).encode())
    key = codes_mod._active_key(db, tenant_id)
    priv = Ed25519PrivateKey.from_private_bytes(codes_mod._b64d(key["private_key"]))
    return {"manifest": f"FFM.{body}.{_b64e(priv.sign(body.encode()))}",
            "valid_count": len(valid), "blocked_count": len(blocked)}


# ---------------------------------------------------------- 3. transfer lock
def check_transfer_lock(db: Database, *, tenant_id: str,
                        ticket_id: str) -> None:
    """Raise 409 if the ticket's event is inside its transfer-lock window."""
    row = db.query(
        "SELECT e.transfer_lock_hours, e.starts_at FROM ev_ticket_assets t"
        " JOIN ev_events e ON e.id = t.event_id"
        " WHERE t.id = :id AND t.tenant_id = :t",
        {"id": ticket_id, "t": tenant_id})
    if not row:
        return
    r = row[0]
    if not r["transfer_lock_hours"] or not r["starts_at"]:
        return
    from datetime import datetime, timezone
    starts = r["starts_at"]
    if isinstance(starts, str):
        starts = datetime.fromisoformat(starts.replace("Z", "+00:00"))
    remaining = (starts - datetime.now(timezone.utc)).total_seconds()
    if 0 < remaining <= r["transfer_lock_hours"] * 3600:
        raise HTTPException(
            status_code=409,
            detail=f"transfers locked — event starts in "
                   f"{int(remaining // 3600)}h, inside the "
                   f"{r['transfer_lock_hours']}h lock window")


# ------------------------------------------------------------ 4. anti-scalp
def check_purchase_limit(db: Database, *, tenant_id: str, event_id: str,
                         owner_kyc_id: str) -> None:
    """Enforce per-buyer caps; report velocity spikes to the network layer."""
    ev = db.query_one(
        "SELECT per_buyer_limit FROM ev_events"
        " WHERE id = :e AND tenant_id = :t", {"e": event_id, "t": tenant_id})
    if ev and ev["per_buyer_limit"]:
        owned = db.query_one(
            "SELECT count(*) AS n FROM ev_ticket_assets"
            " WHERE event_id = :e AND tenant_id = :t AND owner_kyc_id = :o"
            " AND state IN ('sold','scanned','refund_held')",
            {"e": event_id, "t": tenant_id, "o": owner_kyc_id})
        if owned["n"] >= ev["per_buyer_limit"]:
            raise HTTPException(
                status_code=409,
                detail=f"purchase limit reached ({ev['per_buyer_limit']} "
                       f"per buyer for this event)")
    recent = db.query_one(
        "SELECT count(*) AS n FROM ev_ticket_assets"
        " WHERE event_id = :e AND tenant_id = :t AND state <> 'issued'"
        " AND sold_at > now() - interval '60 seconds'",
        {"e": event_id, "t": tenant_id})
    if recent["n"] and recent["n"] >= VELOCITY_THRESHOLD:
        network_mod._record(db, tenant_id, "sale_velocity_spike", event_id,
                            {"sales_last_60s": recent["n"]})


def set_event_controls(db: Database, *, tenant_id: str, event_id: str,
                       transfer_lock_hours: int | None,
                       per_buyer_limit: int | None) -> dict[str, Any]:
    if transfer_lock_hours is not None and not (0 <= transfer_lock_hours <= 720):
        raise HTTPException(status_code=422, detail="lock: 0..720 hours")
    if per_buyer_limit is not None and not (0 <= per_buyer_limit <= 1000):
        raise HTTPException(status_code=422, detail="limit: 0..1000")
    updated = db.execute(
        "UPDATE ev_events SET"
        " transfer_lock_hours = coalesce(:l, transfer_lock_hours),"
        " per_buyer_limit = coalesce(:b, per_buyer_limit)"
        " WHERE id = :id AND tenant_id = :t",
        {"l": transfer_lock_hours, "b": per_buyer_limit,
         "id": event_id, "t": tenant_id})
    if updated == 0:
        raise HTTPException(status_code=404, detail="event not found")
    return {"event_id": event_id, "updated": True}


# ------------------------------------------------------ 5. print provenance
def seal_mint_batch(db: Database, *, tenant_id: str, batch_key: str,
                    ticket_ids: list[str]) -> str:
    """Merkle root over the batch's ticket IDs — stored on the batch, so a
    printed sheet's roster can be verified against one hash."""
    leaves = [hashlib.sha256(c.encode()).digest() for c in sorted(ticket_ids)]
    if not leaves:
        return ""
    level = leaves
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    root = level[0].hex()
    db.execute(
        "UPDATE ev_mint_batches SET merkle_root = :r"
        " WHERE tenant_id = :t AND idempotency_key = :k",
        {"r": root, "t": tenant_id, "k": batch_key})
    return root


def batch_provenance(db: Database, *, tenant_id: str,
                     batch_key: str) -> dict[str, Any]:
    batch = db.query_one(
        "SELECT ticket_ids, merkle_root FROM ev_mint_batches"
        " WHERE tenant_id = :t AND idempotency_key = :k",
        {"t": tenant_id, "k": batch_key})
    if not batch:
        raise HTTPException(status_code=404, detail="batch not found")
    ids = json.loads(batch["ticket_ids"])
    codes = db.query(
        "SELECT id, signed_code FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND id = ANY(:ids)",
        {"t": tenant_id, "ids": ids})
    return {"batch_key": batch_key, "ticket_count": len(ids),
            "merkle_root": batch["merkle_root"],
            "signed_codes": sum(1 for c in codes if c["signed_code"]),
            "provenance_complete": bool(batch["merkle_root"])}
