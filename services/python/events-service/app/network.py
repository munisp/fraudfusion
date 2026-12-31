"""Cross-vertical integrity network — the network immune system.

Single-vertical controls catch single-vertical fraud. This layer computes
the patterns that only exist BETWEEN verticals:

  * identity_on_payroll_and_aid — same person drawing a government salary
    while registered as an aid/subsidy beneficiary
  * shared_wallet — one wallet registered to multiple beneficiaries
  * bidder_owner_on_payroll — a bidder's beneficial owner is on the
    tenant's own payroll (procurement insider)
  * policy_verify_spike — a policy code suddenly hot (cloned/fake codes
    circulating)
  * credential_holder_on_payroll_unverified — payroll person whose identity
    holds a revoked credential

Every finding is persisted ONCE (UNIQUE tenant+kind+entity) so rerunning
the sweep never floods the queue — new findings only.
"""

from __future__ import annotations

import secrets
from typing import Any

from .db import Database

VERIFY_SPIKE_THRESHOLD = 10


def _record(db: Database, tenant_id: str, kind: str, entity_key: str,
            detail: dict) -> bool:
    """Persist a finding once. Returns True if it is new."""
    inserted = db.execute(
        "INSERT INTO iv_network_alerts (id, tenant_id, kind, entity_key,"
        " detail) VALUES (:id, :t, :k, :e, cast(:d as jsonb))"
        " ON CONFLICT (tenant_id, kind, entity_key) DO NOTHING",
        {"id": f"nal_{secrets.token_hex(12)}", "t": tenant_id, "k": kind,
         "e": entity_key, "d": __import__("json").dumps(detail)})
    return inserted > 0


def sweep(db: Database, *, tenant_id: str) -> dict[str, Any]:
    """Compute cross-vertical patterns and persist new alerts. Idempotent."""
    new = 0

    # 1. Same identity on payroll and aid lists.
    for row in db.query(
            "SELECT p.identity_hash, p.full_name, b.program"
            " FROM iv_payroll_persons p"
            " JOIN iv_beneficiaries b"
            " ON b.identity_hash = p.identity_hash AND b.tenant_id = :t"
            " WHERE p.tenant_id = :t AND p.status = 'active'"
            " AND b.status = 'verified'", {"t": tenant_id}):
        new += _record(db, tenant_id, "identity_on_payroll_and_aid",
                       row["identity_hash"],
                       {"name": row["full_name"], "program": row["program"]})

    # 2. One wallet serving multiple beneficiaries (diversion ring).
    for row in db.query(
            "SELECT wallet_ref, count(*) AS n,"
            " array_agg(full_name) AS names FROM iv_beneficiaries"
            " WHERE tenant_id = :t AND status = 'verified'"
            " GROUP BY wallet_ref HAVING count(*) > 1", {"t": tenant_id}):
        new += _record(db, tenant_id, "shared_wallet", row["wallet_ref"],
                       {"beneficiaries": row["n"], "names": row["names"]})

    # 3. Bidder's beneficial owner on the buyer's own payroll.
    for row in db.query(
            "SELECT DISTINCT b.id AS bidder_id, b.name AS bidder,"
            " p.full_name AS insider FROM iv_bidders b"
            " JOIN iv_payroll_persons p ON p.tenant_id = :t"
            " AND position(lower(p.full_name)"
            " in lower(b.beneficial_owners)) > 0"
            " WHERE b.tenant_id = :t", {"t": tenant_id}):
        new += _record(db, tenant_id, "bidder_owner_on_payroll",
                       row["bidder_id"],
                       {"bidder": row["bidder"], "insider": row["insider"]})

    # 4. Policy verify spikes (cloned codes circulating).
    for row in db.query(
            "SELECT policy_code, verify_count FROM iv_policies"
            " WHERE tenant_id = :t AND verify_count >= :th",
            {"t": tenant_id, "th": VERIFY_SPIKE_THRESHOLD}):
        new += _record(db, tenant_id, "policy_verify_spike",
                       row["policy_code"],
                       {"verify_count": row["verify_count"]})

    # 5. Payroll identities holding revoked credentials.
    for row in db.query(
            "SELECT c.credential_ref, c.title, p.full_name"
            " FROM iv_credentials c"
            " JOIN iv_payroll_persons p"
            " ON p.identity_hash = c.holder_identity_hash"
            " AND p.tenant_id = :t"
            " WHERE c.tenant_id = :t AND c.status = 'revoked'"
            " AND p.status = 'active'", {"t": tenant_id}):
        new += _record(db, tenant_id, "revoked_credential_on_payroll",
                       row["credential_ref"],
                       {"name": row["full_name"], "title": row["title"]})

    return {"new_alerts": new}


def list_alerts(db: Database, *, tenant_id: str,
                status: str | None = None) -> dict[str, Any]:
    if status:
        rows = db.query(
            "SELECT id, kind, entity_key, detail, status, created_at"
            " FROM iv_network_alerts WHERE tenant_id = :t AND status = :s"
            " ORDER BY created_at DESC", {"t": tenant_id, "s": status})
    else:
        rows = db.query(
            "SELECT id, kind, entity_key, detail, status, created_at"
            " FROM iv_network_alerts WHERE tenant_id = :t"
            " ORDER BY created_at DESC", {"t": tenant_id})
    for r in rows:
        r["created_at"] = str(r["created_at"])
    return {"alerts": rows, "count": len(rows)}


def update_alert(db: Database, *, tenant_id: str, alert_id: str,
                 status: str) -> dict[str, Any]:
    if status not in ("acknowledged", "resolved"):
        from fastapi import HTTPException
        raise HTTPException(status_code=422, detail="invalid status")
    updated = db.execute(
        "UPDATE iv_network_alerts SET status = :s"
        " WHERE id = :id AND tenant_id = :t AND status <> 'resolved'",
        {"s": status, "id": alert_id, "t": tenant_id})
    if updated == 0:
        from fastapi import HTTPException
        raise HTTPException(status_code=409,
                            detail="alert not found or already resolved")
    return {"alert_id": alert_id, "status": status}
