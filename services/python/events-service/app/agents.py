"""Community trust agents (Round 64).

In low-trust markets trust flows through PEOPLE — the POS agent on the
corner, the market-association chairman, the campus rep. This module gives
those known local figures a verifiable public record: enrollment,
assisted verifications (an agent helps a buyer check a code), and
endorsements. The agent's public page shows a track record they build by
serving their community — and lose if they abuse it.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import outbox
from . import pii


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def enroll_agent(db: Database, *, tenant_id: str, name: str,
                 location: str | None, phone: str | None,
                 enrolled_by: str) -> dict[str, Any]:
    if not name.strip():
        raise HTTPException(status_code=422, detail="name required")
    aid = f"agt_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ev_trust_agents (id, tenant_id, name, location,"
        " phone_h, enrolled_by, created_at)"
        " VALUES (:id, :t, :n, :l, :p, :e, :ts)",
        {"id": aid, "t": tenant_id, "n": name.strip(), "l": location,
         "p": pii.pii_hash(phone), "e": enrolled_by, "ts": _utcnow()})
    outbox.emit(db, tenant_id=tenant_id, event_type="agents.enrolled",
                entity_id=aid, payload={"name": name.strip()})
    return {"agent_id": aid, "status": "active"}


def attest(db: Database, *, tenant_id: str, agent_id: str, kind: str,
           subject_ref: str | None) -> dict[str, Any]:
    """Record an assisted verification or endorsement. Public by design —
    the whole point is that the community sees the agent's service."""
    if kind not in ("assisted_verify", "endorsement"):
        raise HTTPException(
            status_code=422,
            detail="kind must be assisted_verify|endorsement")
    a = db.query_one(
        "SELECT status FROM ev_trust_agents WHERE id = :a"
        " AND tenant_id = :t", {"a": agent_id, "t": tenant_id})
    if not a:
        raise HTTPException(status_code=404, detail="agent not found")
    if a["status"] != "active":
        raise HTTPException(status_code=409,
                            detail=f"agent is '{a['status']}'")
    iid = f"att_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ev_agent_attestations (id, tenant_id, agent_id,"
        " kind, subject_ref, created_at)"
        " VALUES (:id, :t, :a, :k, :s, :ts)",
        {"id": iid, "t": tenant_id, "a": agent_id, "k": kind,
         "s": subject_ref, "ts": _utcnow()})
    return {"attestation_id": iid, "kind": kind}


def public_agent(db: Database, *, tenant_id: str,
                 agent_id: str) -> dict[str, Any]:
    """The agent's public trust card — what a buyer sees when the agent's
    poster QR is scanned."""
    a = db.query_one(
        "SELECT name, location, status, created_at FROM ev_trust_agents"
        " WHERE id = :a AND tenant_id = :t", {"a": agent_id, "t": tenant_id})
    if not a:
        raise HTTPException(status_code=404, detail="agent not found")
    stats = db.query_one(
        "SELECT count(*) FILTER (WHERE kind = 'assisted_verify') AS helped,"
        " count(*) FILTER (WHERE kind = 'endorsement') AS endorsed"
        " FROM ev_agent_attestations WHERE tenant_id = :t AND agent_id = :a",
        {"t": tenant_id, "a": agent_id})
    return {
        "agent_id": agent_id,
        "name": a["name"],
        "location": a["location"],
        "status": a["status"],
        "since": a["created_at"],
        "verifications_assisted": int(stats["helped"]),
        "endorsements": int(stats["endorsed"]),
    }
