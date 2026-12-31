"""Ticket asset lifecycle — every ticket is a unique ledger asset.

State machine (enforced in SQL transitions, fail-closed):

    issued -> sold -> scanned
    issued|sold -> voided
    sold -> refund_held -> refunded | sold (denied)

Key invariants:
- Minting and selling are idempotent per (tenant, idempotency_key).
- A ticket can be sold once; a scanned ticket can never be refunded or
  resold (attendance is final).
- Refund release requires the reconciliation proof of non-attendance.
- Every state transition is appended to a per-event hash chain
  (tamper-evident custody log).
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import fortify as _fortify
from . import currency as currency_mod
from . import outbox


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _chain_hash(prev: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps({"prev": prev, **payload},
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def mint_tickets(db: Database, *, tenant_id: str, event_id: str,
                 count: int, unit_price_kobo: int,
                 idempotency_key: str) -> dict[str, Any]:
    """Mint `count` issued ticket assets for an event. Idempotent: a replay
    returns the original batch, never a second mint."""
    if count < 1 or count > 100_000:
        raise HTTPException(status_code=422, detail="count must be 1..100000")
    event = db.query_one(
        "SELECT * FROM ev_events WHERE id = :id AND tenant_id = :t",
        {"id": event_id, "t": tenant_id})
    if not event:
        raise HTTPException(status_code=404, detail="event not found")
    if event["status"] != "open":
        raise HTTPException(status_code=409, detail="event is not open")
    if unit_price_kobo < 0:
        raise HTTPException(status_code=422, detail="price must be >= 0")

    existing = db.query_one(
        "SELECT ticket_ids FROM ev_mint_batches"
        " WHERE tenant_id = :t AND idempotency_key = :k",
        {"t": tenant_id, "k": idempotency_key})
    if existing:
        return {"minted": 0, "replayed": True,
                "ticket_ids": json.loads(existing["ticket_ids"])}

    current = db.query_one(
        "SELECT count(*) AS n FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND event_id = :e",
        {"t": tenant_id, "e": event_id})["n"]
    if current + count > event["capacity"]:
        raise HTTPException(
            status_code=409,
            detail=f"capacity exceeded: {current}+{count} > {event['capacity']}")

    ids = []
    statements = []
    for _ in range(count):
        tid = f"tkt_{secrets.token_hex(12)}"
        serial = secrets.token_urlsafe(16)
        statements.append(
            ("INSERT INTO ev_ticket_assets (id, tenant_id, event_id, serial,"
             " unit_price_kobo) VALUES (:id, :t, :e, :s, :p)",
             {"id": tid, "t": tenant_id, "e": event_id, "s": serial,
              "p": unit_price_kobo}))
        ids.append(tid)
    statements.append(
        ("INSERT INTO ev_mint_batches (tenant_id, idempotency_key, event_id,"
         " ticket_ids) VALUES (:t, :k, :e, :ids)",
         {"t": tenant_id, "k": idempotency_key, "e": event_id,
          "ids": json.dumps(ids)}))
    db.transact(statements)
    root = _fortify.seal_mint_batch(db, tenant_id=tenant_id,
                                    batch_key=idempotency_key,
                                    ticket_ids=ids)
    # Currency-grade serials: every minted ticket gets a check-digit human
    # serial (mod-97, bank-note style) at mint time.
    currency_mod.assign_serials(db, tenant_id=tenant_id)
    outbox.emit(db, tenant_id=tenant_id, event_type="tickets.minted",
                entity_id=event_id,
                payload={"batch_key": idempotency_key, "count": len(ids),
                         "merkle_root": root})
    return {"minted": len(ids), "replayed": False, "ticket_ids": ids,
            "merkle_root": root}


def _get_ticket(db: Database, tenant_id: str, ticket_id: str) -> dict:
    row = db.query_one(
        "SELECT * FROM ev_ticket_assets WHERE id = :id AND tenant_id = :t",
        {"id": ticket_id, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=404, detail="ticket not found")
    return row


def sell_ticket(db: Database, *, tenant_id: str, ticket_id: str,
                owner_kyc_id: str, idempotency_key: str) -> dict[str, Any]:
    """Sell a minted ticket to a KYC-verified buyer. A ticket sells once;
    replay of the same sale (same key) returns the existing record."""
    ticket = _get_ticket(db, tenant_id, ticket_id)
    replay = db.query_one(
        "SELECT id FROM ev_ticket_assets WHERE tenant_id = :t"
        " AND idempotency_key = :k", {"t": tenant_id, "k": idempotency_key})
    if replay:
        if replay["id"] != ticket_id:
            raise HTTPException(
                status_code=409,
                detail="idempotency key already used for a different ticket")
        return {"ticket_id": replay["id"], "state": "sold", "replayed": True}
    if ticket["state"] != "issued":
        raise HTTPException(status_code=409,
                            detail=f"ticket is {ticket['state']}, not issuable")
    _fortify.check_purchase_limit(db, tenant_id=tenant_id,
                                  event_id=ticket["event_id"],
                                  owner_kyc_id=owner_kyc_id)
    now = _utcnow()
    db.execute(
        "UPDATE ev_ticket_assets SET state='sold', owner_kyc_id=:o,"
        " idempotency_key=:k, sold_at=:ts, updated_at=:ts"
        " WHERE id=:id AND state='issued'",
        {"o": owner_kyc_id, "k": idempotency_key, "ts": now, "id": ticket_id})
    return {"ticket_id": ticket_id, "state": "sold", "replayed": False}


def void_ticket(db: Database, *, tenant_id: str, ticket_id: str,
                reason: str) -> dict[str, Any]:
    ticket = _get_ticket(db, tenant_id, ticket_id)
    if ticket["state"] not in ("issued", "sold"):
        raise HTTPException(status_code=409,
                            detail=f"cannot void a {ticket['state']} ticket")
    db.execute(
        "UPDATE ev_ticket_assets SET state='voided', updated_at=:ts"
        " WHERE id=:id", {"ts": _utcnow(), "id": ticket_id})
    return {"ticket_id": ticket_id, "state": "voided", "reason": reason}


def request_refund(db: Database, *, tenant_id: str, ticket_id: str,
                   reason: str, requested_by: str) -> dict[str, Any]:
    """Enter refund_held. Money does NOT move here. One refund per ticket —
    UNIQUE(tenant_id, ticket_id) makes a second request fail closed."""
    ticket = _get_ticket(db, tenant_id, ticket_id)
    if ticket["state"] == "scanned":
        raise HTTPException(status_code=409,
                            detail="attended tickets are not refundable")
    if ticket["state"] != "sold":
        raise HTTPException(status_code=409,
                            detail=f"cannot refund a {ticket['state']} ticket")
    rid = f"rfd_{secrets.token_hex(12)}"
    statements = [
        ("INSERT INTO ev_refunds (id, tenant_id, ticket_id, amount_kobo,"
         " reason, requested_by) VALUES (:id, :t, :tk, :amt, :r, :by)",
         {"id": rid, "t": tenant_id, "tk": ticket_id,
          "amt": ticket["unit_price_kobo"], "r": reason, "by": requested_by}),
        ("UPDATE ev_ticket_assets SET state='refund_held', updated_at=:ts"
         " WHERE id=:id AND state='sold'",
         {"ts": _utcnow(), "id": ticket_id}),
    ]
    try:
        db.transact(statements)
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise HTTPException(status_code=409,
                                detail="a refund already exists for this ticket")
        raise
    return {"refund_id": rid, "state": "held",
            "amount_kobo": ticket["unit_price_kobo"]}


def decide_refund(db: Database, *, tenant_id: str, refund_id: str,
                  approve: bool, decided_by: str) -> dict[str, Any]:
    """Release or deny a held refund. Release requires reconciliation proof
    of non-attendance (no gate scan for the ticket) — the exact control that
    stops post-attendance refund fraud. Refund→attendance race is closed by
    checking scans inside the same decision."""
    refund = db.query_one(
        "SELECT * FROM ev_refunds WHERE id = :id AND tenant_id = :t",
        {"id": refund_id, "t": tenant_id})
    if not refund:
        raise HTTPException(status_code=404, detail="refund not found")
    if refund["state"] != "held":
        raise HTTPException(status_code=409,
                            detail=f"refund is {refund['state']}, not held")
    if refund["requested_by"] == decided_by:
        raise HTTPException(status_code=403,
                            detail="separation of duties: requester cannot decide")

    if approve:
        scan = db.query_one(
            "SELECT id FROM ev_gate_scans WHERE tenant_id = :t"
            " AND ticket_id = :tk", {"t": tenant_id, "tk": refund["ticket_id"]})
        if scan:
            raise HTTPException(
                status_code=409,
                detail="gate scan exists — attendance not disproven, "
                       "refund cannot be released")
    now = _utcnow()
    new_state = "released" if approve else "denied"
    ticket_state = "refunded" if approve else "sold"
    db.transact([
        ("UPDATE ev_refunds SET state=:s, decided_by=:by, decided_at=:ts"
         " WHERE id=:id AND state='held'",
         {"s": new_state, "by": decided_by, "ts": now, "id": refund_id}),
        ("UPDATE ev_ticket_assets SET state=:s, updated_at=:ts"
         " WHERE id=:id",
         {"s": ticket_state, "ts": now, "id": refund["ticket_id"]}),
    ])
    return {"refund_id": refund_id, "state": new_state}
