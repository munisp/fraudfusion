"""Cashless-venue payments — anti QR-swap by construction.

A payment QR is a signed FF1 payee code bound to terminal + merchant +
arena. The payer's confirmation screen renders the MERCHANT NAME FROM THE
SERVER — never from the QR — so a swapped sticker exposes itself instantly
(the screen shows the fraudster's own merchant name, or UNREGISTERED).
Wrong-merchant reports feed the swap detector; velocity spikes on a single
terminal trip the behavioral scorer.
"""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import codes as codes_mod
from . import outbox


def register_merchant(db: Database, *, tenant_id: str, name: str,
                      stall_ref: str) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id, status FROM ev_merchants"
        " WHERE tenant_id = :t AND stall_ref = :s",
        {"t": tenant_id, "s": stall_ref})
    if existing:
        return {"merchant_id": existing["id"], "replayed": True}
    mid = f"mch_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ev_merchants (id, tenant_id, name, stall_ref)"
        " VALUES (:id, :t, :n, :s)",
        {"id": mid, "t": tenant_id, "n": name, "s": stall_ref})
    return {"merchant_id": mid, "replayed": False}


def bind_terminal(db: Database, *, tenant_id: str, terminal_id: str,
                  merchant_id: str,
                  event_id: str | None = None) -> dict[str, Any]:
    term = db.query_one(
        "SELECT id FROM ev_pos_terminals WHERE id = :id AND tenant_id = :t",
        {"id": terminal_id, "t": tenant_id})
    if not term:
        raise HTTPException(status_code=404, detail="terminal not found")
    m = db.query_one(
        "SELECT status FROM ev_merchants WHERE id = :id AND tenant_id = :t",
        {"id": merchant_id, "t": tenant_id})
    if not m:
        raise HTTPException(status_code=404, detail="merchant not found")
    if m["status"] != "active":
        raise HTTPException(status_code=409, detail="merchant suspended")
    if event_id:
        ev = db.query_one(
            "SELECT id FROM ev_events WHERE id = :id AND tenant_id = :t",
            {"id": event_id, "t": tenant_id})
        if not ev:
            raise HTTPException(status_code=404, detail="event not found")
    db.execute(
        "UPDATE ev_pos_terminals SET merchant_id = :m, event_id = :e"
        " WHERE id = :id",
        {"m": merchant_id, "e": event_id, "id": terminal_id})
    return {"terminal_id": terminal_id, "merchant_id": merchant_id,
            "event_id": event_id}


def issue_payee_code(db: Database, *, tenant_id: str,
                     terminal_id: str) -> dict[str, Any]:
    term = db.query_one(
        "SELECT merchant_id, event_id FROM ev_pos_terminals"
        " WHERE id = :id AND tenant_id = :t",
        {"id": terminal_id, "t": tenant_id})
    if not term or not term["merchant_id"]:
        raise HTTPException(status_code=409,
                            detail="terminal not bound to a merchant")
    code = codes_mod._sign(db, tenant_id, "payee", terminal_id,
                           extra={"ev": term["event_id"],
                                  "m": term["merchant_id"]})
    return {"terminal_id": terminal_id, "payee_code": code,
            "format": "FF1.ed25519"}


def public_payee_lookup(db: Database, *, code: str) -> dict[str, Any]:
    """Token-free: who would this QR actually pay? Tenant comes from the
    signed payload; forged payloads fail signature verification upstream."""
    try:
        _, body, _ = code.split(".")
        import json
        payload = json.loads(codes_mod._b64d(body))
        tenant_id = payload["tn"]
    except Exception:
        raise HTTPException(status_code=422, detail="malformed code")
    if payload.get("t") != "payee":
        raise HTTPException(status_code=422, detail="not a payee code")
    v = codes_mod.verify_code(db, tenant_id=tenant_id, code=code)
    if v["signature"] != "valid":
        return {"verdict": "reject", "detail": "forged or tampered code"}
    term = db.query_one(
        "SELECT pt.id, pt.label, pt.event_id, pt.merchant_id,"
        " m.name AS merchant_name, m.stall_ref, m.status"
        " FROM ev_pos_terminals pt JOIN ev_merchants m"
        " ON m.id = pt.merchant_id"
        " WHERE pt.id = :id AND pt.tenant_id = :t",
        {"id": payload["id"], "t": tenant_id})
    if not term:
        return {"verdict": "reject", "detail": "unregistered terminal"}
    if term["status"] != "active":
        return {"verdict": "reject", "detail": "merchant suspended"}
    # venue scoping: the code must match the terminal's bound arena
    if payload.get("ev") != term["event_id"]:
        return {"verdict": "reject",
                "detail": "code not valid for this venue"}
    return {"verdict": "payee_ok", "merchant_name": term["merchant_name"],
            "merchant_id": term["merchant_id"],
            "stall_ref": term["stall_ref"], "terminal_label": term["label"],
            "event_id": term["event_id"], "terminal_id": term["id"],
            "tenant_id": tenant_id}


def _holdback_hours() -> int:
    try:
        return max(0, int(os.environ.get("FF_MERCHANT_HOLDBACK_HOURS", "24")))
    except ValueError:
        return 24


def confirm_payment(db: Database, *, terminal_id: str, merchant_id: str,
                    tenant_id: str, amount_kobo: int) -> dict[str, Any]:
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="amount must be > 0")
    pid = f"pay_{secrets.token_hex(10)}"
    # W5: settlement holdback — a fly-by-night merchant can't collect for an
    # hour and vanish before settlement. Funds only become settleable after
    # the holdback window (default 24h).
    hold_until = (datetime.now(timezone.utc)
                  + timedelta(hours=_holdback_hours())).isoformat()
    db.execute(
        "INSERT INTO ev_payment_intents (id, tenant_id, terminal_id,"
        " merchant_id, amount_kobo, holdback_until)"
        " VALUES (:id, :t, :tm, :m, :a, :h)",
        {"id": pid, "t": tenant_id, "tm": terminal_id, "m": merchant_id,
         "a": amount_kobo, "h": hold_until})
    outbox.emit(db, tenant_id=tenant_id, event_type="payments.confirmed",
                entity_id=pid, payload={"terminal_id": terminal_id,
                                        "merchant_id": merchant_id,
                                        "amount_kobo": amount_kobo})
    return {"payment_id": pid, "status": "confirmed",
            "settleable_after": hold_until}


def settlement_ready(db: Database, *, tenant_id: str) -> dict[str, Any]:
    """Confirmed payments past their holdback window, grouped by merchant —
    this (not raw confirms) is what settlement may pay out."""
    now = datetime.now(timezone.utc).isoformat()
    rows = db.query(
        "SELECT merchant_id, count(*) AS payments,"
        " sum(amount_kobo) AS amount_kobo FROM ev_payment_intents"
        " WHERE tenant_id = :t AND status = 'confirmed'"
        " AND (holdback_until IS NULL OR holdback_until <= :now)"
        " GROUP BY merchant_id", {"t": tenant_id, "now": now})
    return {"as_of": now, "settleable": [dict(r) for r in rows]}


def report_wrong_merchant(db: Database, *, terminal_id: str,
                          merchant_id: str, tenant_id: str,
                          reporter_fp: str | None = None) -> dict[str, Any]:
    pid = f"pay_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ev_payment_intents (id, tenant_id, terminal_id,"
        " merchant_id, status) VALUES (:id, :t, :tm, :m,"
        " 'reported_wrong_merchant')",
        {"id": pid, "t": tenant_id, "tm": terminal_id, "m": merchant_id})
    # W5: corroboration record — reports are anonymous by design, so we
    # fingerprint the reporter (keyed HMAC of source) to stop one actor
    # flooding a rival merchant with false swap reports.
    db.execute(
        "INSERT INTO ev_swap_reports (id, tenant_id, terminal_id,"
        " merchant_id, reporter_fp, created_at)"
        " VALUES (:id, :t, :tm, :m, :fp, :ts)",
        {"id": f"rep_{secrets.token_hex(10)}", "t": tenant_id,
         "tm": terminal_id, "m": merchant_id,
         "fp": reporter_fp or "unknown",
         "ts": datetime.now(timezone.utc).isoformat()})
    outbox.emit(db, tenant_id=tenant_id,
                event_type="payments.wrong_merchant_report",
                entity_id=terminal_id, payload={"merchant_id": merchant_id})
    return {"report_id": pid, "status": "reported"}


def swap_alerts(db: Database, *, tenant_id: str,
                event_id: str) -> dict[str, Any]:
    """Terminals with wrong-merchant reports. Severity is corroborated:
    reports from 2+ DISTINCT reporter fingerprints = 'confirmed' (inspect
    and suspend now); a single source = 'unverified' (could be a rival
    merchant's smear — inspect, but don't auto-suspend on it)."""
    rows = db.query(
        "SELECT terminal_id, merchant_id,"
        " count(*) AS reports,"
        " count(DISTINCT reporter_fp) AS distinct_reporters"
        " FROM ev_swap_reports WHERE tenant_id = :t"
        " GROUP BY terminal_id, merchant_id", {"t": tenant_id})
    suspects = []
    for r in rows:
        d = dict(r)
        d["severity"] = ("confirmed" if d["distinct_reporters"] >= 2
                         else "unverified")
        suspects.append(d)
    return {"event_id": event_id, "swap_suspects": suspects}
