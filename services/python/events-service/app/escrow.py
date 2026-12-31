"""Digital escrow — conditional payments for delivery/supplier trust.

State machine (SQL-enforced):

    funded -> released          (delivery confirmed by the buyer)
    funded -> refunded          (mutual cancel / failed delivery)
    funded -> disputed -> released | refunded   (SoD-resolved)

Money states are the control-ledger pattern: every transition is a guarded
UPDATE that fails closed if the precondition state is not met, so a double
release or a release-after-refund is physically impossible.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_escrow(db: Database, *, tenant_id: str, buyer_ref: str,
                  seller_ref: str, amount_kobo: int, condition_desc: str,
                  idempotency_key: str,
                  currency: str = "NGN") -> dict[str, Any]:
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="amount must be positive")
    replay = db.query_one(
        "SELECT id, state FROM ev_escrows WHERE tenant_id = :t"
        " AND idempotency_key = :k", {"t": tenant_id, "k": idempotency_key})
    if replay:
        return {"escrow_id": replay["id"], "state": replay["state"],
                "replayed": True}
    eid = f"esc_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO ev_escrows (id, tenant_id, buyer_ref, seller_ref,"
        " amount_kobo, currency, condition_desc, idempotency_key)"
        " VALUES (:id, :t, :b, :s, :a, :c, :cd, :k)",
        {"id": eid, "t": tenant_id, "b": buyer_ref, "s": seller_ref,
         "a": amount_kobo, "c": currency, "cd": condition_desc,
         "k": idempotency_key})
    return {"escrow_id": eid, "state": "funded", "replayed": False}


def _get(db: Database, tenant_id: str, escrow_id: str) -> dict:
    row = db.query_one(
        "SELECT * FROM ev_escrows WHERE id = :id AND tenant_id = :t",
        {"id": escrow_id, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=404, detail="escrow not found")
    return row


def confirm_delivery(db: Database, *, tenant_id: str, escrow_id: str,
                     confirmed_by: str) -> dict[str, Any]:
    """Buyer confirms the condition (delivery). Releases funds to seller.
    Guarded: only a funded escrow can release, exactly once."""
    esc = _get(db, tenant_id, escrow_id)
    if esc["state"] != "funded":
        raise HTTPException(status_code=409,
                            detail=f"escrow is {esc['state']}, not funded")
    n = db.execute(
        "UPDATE ev_escrows SET state='released',"
        " delivery_confirmed_at=:ts, updated_at=:ts"
        " WHERE id=:id AND state='funded'",
        {"ts": _utcnow(), "id": escrow_id})
    if not n:
        raise HTTPException(status_code=409, detail="escrow state changed "
                                                    "concurrently")
    return {"escrow_id": escrow_id, "state": "released"}


def refund_escrow(db: Database, *, tenant_id: str, escrow_id: str,
                  reason: str) -> dict[str, Any]:
    esc = _get(db, tenant_id, escrow_id)
    if esc["state"] != "funded":
        raise HTTPException(status_code=409,
                            detail=f"escrow is {esc['state']}, not refundable")
    n = db.execute(
        "UPDATE ev_escrows SET state='refunded', dispute_reason=:r,"
        " updated_at=:ts WHERE id=:id AND state='funded'",
        {"r": reason, "ts": _utcnow(), "id": escrow_id})
    if not n:
        raise HTTPException(status_code=409, detail="escrow state changed "
                                                    "concurrently")
    return {"escrow_id": escrow_id, "state": "refunded"}


def dispute_escrow(db: Database, *, tenant_id: str, escrow_id: str,
                   disputed_by: str, reason: str) -> dict[str, Any]:
    esc = _get(db, tenant_id, escrow_id)
    if esc["state"] != "funded":
        raise HTTPException(status_code=409,
                            detail=f"escrow is {esc['state']}, not disputable")
    db.execute(
        "UPDATE ev_escrows SET state='disputed', disputed_by=:by,"
        " dispute_reason=:r, updated_at=:ts WHERE id=:id AND state='funded'",
        {"by": disputed_by, "r": reason, "ts": _utcnow(), "id": escrow_id})
    return {"escrow_id": escrow_id, "state": "disputed"}


def resolve_dispute(db: Database, *, tenant_id: str, escrow_id: str,
                    resolution: str, resolved_by: str) -> dict[str, Any]:
    """Resolve a disputed escrow. SoD: the resolver cannot be the party that
    raised the dispute."""
    esc = _get(db, tenant_id, escrow_id)
    if esc["state"] != "disputed":
        raise HTTPException(status_code=409,
                            detail=f"escrow is {esc['state']}, not disputed")
    if esc["disputed_by"] == resolved_by:
        raise HTTPException(status_code=403,
                            detail="separation of duties: the disputing party "
                                   "cannot resolve their own dispute")
    if resolution not in ("released", "refunded"):
        raise HTTPException(status_code=422,
                            detail="resolution must be released|refunded")
    db.execute(
        "UPDATE ev_escrows SET state=:s, resolved_by=:by, updated_at=:ts"
        " WHERE id=:id AND state='disputed'",
        {"s": resolution, "by": resolved_by, "ts": _utcnow(), "id": escrow_id})
    return {"escrow_id": escrow_id, "state": resolution}
