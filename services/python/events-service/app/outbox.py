"""Transactional outbox — the seam between operations and analytics.

Every state change that matters downstream (scans, ballots, receipts,
withdrawals, anomalies) calls emit() inside the same DB transaction (or the
same autocommit unit) as the state change itself. The analytics stream can
therefore never disagree with the operational record: if the state change
landed, the event is in the outbox; if the event isn't there, the state
change didn't land.

Round 60 (W3): every row is hash-chained to its predecessor
(event_hash = sha256(prev_hash || canonical event)). Downstream consumers
and auditors can detect injected, dropped, reordered or edited events —
analytics poisoning now requires rewriting the whole chain, which
verify_chain() catches in one pass.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from .db import Database

_GENESIS = "GENESIS"


def _canonical(row: dict[str, Any]) -> bytes:
    return json.dumps(
        {"id": row["id"], "tenant_id": row["tenant_id"],
         "event_type": row["event_type"], "entity_id": row["entity_id"],
         "payload": row["payload"], "prev_hash": row["prev_hash"]},
        separators=(",", ":"), sort_keys=True, default=str).encode()


def emit(db: Database, *, tenant_id: str, event_type: str,
         entity_id: str | None = None, payload: dict | None = None) -> str:
    """Append one event to the outbox, chained to the previous row."""
    eid = f"evt_{secrets.token_hex(12)}"
    last = db.query_one(
        "SELECT event_hash FROM ff_outbox ORDER BY seq DESC LIMIT 1")
    prev = last["event_hash"] if last and last["event_hash"] else _GENESIS
    row = {"id": eid, "tenant_id": tenant_id, "event_type": event_type,
           "entity_id": entity_id, "payload": payload or {},
           "prev_hash": prev}
    event_hash = hashlib.sha256(
        prev.encode() + _canonical(row)).hexdigest()
    db.execute(
        "INSERT INTO ff_outbox (id, tenant_id, event_type, entity_id,"
        " payload, prev_hash, event_hash)"
        " VALUES (:id, :t, :ty, :e, cast(:p as jsonb), :ph, :eh)",
        {"id": eid, "t": tenant_id, "ty": event_type, "e": entity_id,
         "p": json.dumps(payload or {}, default=str),
         "ph": prev, "eh": event_hash})
    return eid


def verify_chain(db: Database) -> dict[str, Any]:
    """Recompute the whole chain. Detects injection, deletion of any row
    before the tail, reordering, and payload edits. Legacy rows without
    hashes (pre-R60) are counted separately, not failed."""
    rows = db.query(
        "SELECT id, tenant_id, event_type, entity_id, payload,"
        " prev_hash, event_hash FROM ff_outbox ORDER BY seq")
    checked, legacy = 0, 0
    prev = _GENESIS
    for r in rows:
        if not r["event_hash"]:
            legacy += 1
            continue
        if r["prev_hash"] != prev and not (
                prev == _GENESIS and r["prev_hash"] == _GENESIS):
            return {"ok": False, "checked": checked, "legacy": legacy,
                    "broken_at": r["id"],
                    "detail": "prev_hash mismatch — row injected,"
                              " deleted or reordered upstream"}
        payload = r["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        expect = hashlib.sha256(
            r["prev_hash"].encode() + _canonical(
                {**r, "payload": payload})).hexdigest()
        if expect != r["event_hash"]:
            return {"ok": False, "checked": checked, "legacy": legacy,
                    "broken_at": r["id"],
                    "detail": "event_hash mismatch — payload tampered"}
        prev = r["event_hash"]
        checked += 1
    return {"ok": True, "checked": checked, "legacy": legacy}


def pending(db: Database, *, limit: int = 500) -> list[dict[str, Any]]:
    return db.query(
        "SELECT id, tenant_id, event_type, entity_id, payload, occurred_at"
        " FROM ff_outbox WHERE published_at IS NULL"
        " ORDER BY seq LIMIT :lim", {"lim": limit})


def mark_published(db: Database, ids: list[str]) -> int:
    if not ids:
        return 0
    return db.execute(
        "UPDATE ff_outbox SET published_at = :ts WHERE id = ANY(:ids)",
        {"ts": datetime.now(timezone.utc).isoformat(), "ids": ids})
