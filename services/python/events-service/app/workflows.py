"""Durable-timer activities — registered as Temporal activities at deploy
(orchestrator's temporal worker), and equally runnable from the mlops
cronjob. Each is a pure DB function: testable without a Temporal server.

Workflows these back:
  * refund-sla-watch        — refund_held tickets past SLA get escalated
  * withdrawal-stale-watch  — requested withdrawals idle > 24h get escalated
  * scheme-freeze-review    — frozen schemes get periodic reassessment
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Any

from .db import Database
from . import outbox


def escalate_stale_refund_holds(db: Database, *, tenant_id: str,
                                sla_hours: int = 48) -> dict[str, Any]:
    cutoff = (datetime.now(timezone.utc)
              - timedelta(hours=sla_hours)).isoformat()
    rows = db.query(
        "SELECT id, event_id FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND state = 'refund_held'"
        " AND updated_at < :c", {"t": tenant_id, "c": cutoff})
    for r in rows:
        outbox.emit(db, tenant_id=tenant_id,
                    event_type="workflow.refund_sla_breach",
                    entity_id=r["id"], payload={"event_id": r["event_id"],
                                                "sla_hours": sla_hours})
    return {"stale_refund_holds": len(rows), "sla_hours": sla_hours}


def escalate_stale_withdrawals(db: Database, *, tenant_id: str,
                               stale_hours: int = 24) -> dict[str, Any]:
    cutoff = (datetime.now(timezone.utc)
              - timedelta(hours=stale_hours)).isoformat()
    rows = db.query(
        "SELECT id, warehouse_id, requested_by FROM wh_withdrawals"
        " WHERE tenant_id = :t AND status = 'requested'"
        " AND created_at < :c", {"t": tenant_id, "c": cutoff})
    for r in rows:
        outbox.emit(db, tenant_id=tenant_id,
                    event_type="workflow.withdrawal_stale",
                    entity_id=r["id"],
                    payload={"warehouse_id": r["warehouse_id"],
                             "requested_by": r["requested_by"],
                             "stale_hours": stale_hours})
    return {"stale_withdrawals": len(rows), "stale_hours": stale_hours}


def scheme_freeze_review(db: Database, *, tenant_id: str) -> dict[str, Any]:
    """Frozen schemes are re-assessed on schedule; the review is recorded
    so the freeze is a maintained control, not a forgotten flag."""
    rows = db.query(
        "SELECT id FROM iv_schemes WHERE tenant_id = :t AND status = 'frozen'",
        {"t": tenant_id})
    for r in rows:
        outbox.emit(db, tenant_id=tenant_id,
                    event_type="workflow.scheme_freeze_review",
                    entity_id=r["id"], payload={})
    return {"frozen_schemes_reviewed": len(rows)}
