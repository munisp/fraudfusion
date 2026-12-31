"""Transactional outbox — the seam between operations and analytics.

Every state change that matters downstream (scans, ballots, receipts,
withdrawals, anomalies) calls emit() inside the same DB transaction (or the
same autocommit unit) as the state change itself. The analytics stream can
therefore never disagree with the operational record: if the state change
landed, the event is in the outbox; if the event isn't there, the state
change didn't land.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any

from .db import Database


def emit(db: Database, *, tenant_id: str, event_type: str,
         entity_id: str | None = None, payload: dict | None = None) -> str:
    """Append one event to the outbox. Cheap; called inline."""
    eid = f"evt_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO ff_outbox (id, tenant_id, event_type, entity_id,"
        " payload) VALUES (:id, :t, :ty, :e, cast(:p as jsonb))",
        {"id": eid, "t": tenant_id, "ty": event_type, "e": entity_id,
         "p": json.dumps(payload or {}, default=str)})
    return eid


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
