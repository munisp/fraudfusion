"""Atomic ticket transfer / replacement — the anti code-resale control.

The documented failure mode: buyer, code-holder and refund-entitled person
become three different people once codes change hands informally. The
official transfer retires the old serial and issues a new one to the new
holder IN A SINGLE TRANSACTION — the old code is dead the moment the new
one exists. The same primitive serves staff replacements (damaged
wristbands): old + new numbers are linked forever.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def transfer_ticket(db: Database, *, tenant_id: str, ticket_id: str,
                    new_owner_kyc_id: str, idempotency_key: str,
                    reason: str = "transfer") -> dict[str, Any]:
    """Atomically retire ticket_id's serial and issue a replacement asset to
    the new holder. Only a sold (unscanned) ticket can transfer — attended,
    voided, refunded and refund-held tickets are final. Idempotent on the
    transfer key."""
    replay = db.query_one(
        "SELECT id FROM ev_ticket_assets WHERE tenant_id = :t"
        " AND idempotency_key = :k", {"t": tenant_id, "k": idempotency_key})
    if replay:
        return {"new_ticket_id": replay["id"], "replayed": True}

    ticket = db.query_one(
        "SELECT * FROM ev_ticket_assets WHERE id = :id AND tenant_id = :t",
        {"id": ticket_id, "t": tenant_id})
    if not ticket:
        raise HTTPException(status_code=404, detail="ticket not found")
    if ticket["state"] != "sold":
        raise HTTPException(
            status_code=409,
            detail=f"only a sold, unadmitted ticket can transfer; "
                   f"this ticket is {ticket['state']}")
    from . import fortify as _fortify
    _fortify.check_transfer_lock(db, tenant_id=tenant_id, ticket_id=ticket_id)

    new_id = f"tkt_{secrets.token_hex(12)}"
    new_serial = secrets.token_urlsafe(16)
    now = _utcnow()
    db.transact([
        # Old code retired, linked forward.
        ("UPDATE ev_ticket_assets SET state='voided', replaced_by=:new,"
         " updated_at=:ts WHERE id=:id AND state='sold'",
         {"new": new_id, "ts": now, "id": ticket_id}),
        # New code issued to the new holder, linked backward. Inherits event,
        # price and tier; carries the transfer's idempotency key.
        ("INSERT INTO ev_ticket_assets (id, tenant_id, event_id, serial,"
         " state, owner_kyc_id, unit_price_kobo, idempotency_key, tier,"
         " transfer_of, sold_at) VALUES (:id, :t, :e, :s, 'sold', :o, :p,"
         " :k, :tier, :old, :ts)",
         {"id": new_id, "t": tenant_id, "e": ticket["event_id"],
          "s": new_serial, "o": new_owner_kyc_id,
          "p": ticket["unit_price_kobo"], "k": idempotency_key,
          "tier": ticket["tier"], "old": ticket_id, "ts": now}),
    ])
    return {"new_ticket_id": new_id, "old_ticket_id": ticket_id,
            "replayed": False, "reason": reason}
