"""Voting / AGM & delegate accreditation.

One vote, one credential: delegates are accredited with hash-only PII and a
signed FF1 credential; ballots are choice-hashes (secrecy) bound to a unique
(election, delegate) pair. Revoked or repeat voters are rejected.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import outbox


def _h(text: str) -> str:
    return hashlib.sha256(text.strip().lower().encode()).hexdigest()


def create_election(db: Database, *, tenant_id: str, name: str,
                    starts_at: str | None = None) -> dict[str, Any]:
    eid = f"elc_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO va_elections (id, tenant_id, name, starts_at)"
        " VALUES (:id, :t, :n, :sa)",
        {"id": eid, "t": tenant_id, "n": name, "sa": starts_at})
    return {"election_id": eid, "status": "open"}


def accredit_delegate(db: Database, *, tenant_id: str, election_id: str,
                      delegate_ref: str, full_name: str,
                      phone: str) -> dict[str, Any]:
    el = db.query_one(
        "SELECT status FROM va_elections WHERE id = :id AND tenant_id = :t",
        {"id": election_id, "t": tenant_id})
    if not el:
        raise HTTPException(status_code=404, detail="election not found")
    existing = db.query_one(
        "SELECT id, status FROM va_delegates WHERE tenant_id = :t"
        " AND election_id = :e AND delegate_ref = :r",
        {"t": tenant_id, "e": election_id, "r": delegate_ref})
    if existing:
        return {"delegate_id": existing["id"], "replayed": True}
    did = f"dlg_{secrets.token_hex(10)}"
    from . import codes as codes_mod
    db.execute(
        "INSERT INTO va_delegates (id, tenant_id, election_id, delegate_ref,"
        " name_hash, phone_hash) VALUES (:id, :t, :e, :r, :nh, :ph)",
        {"id": did, "t": tenant_id, "e": election_id, "r": delegate_ref,
         "nh": _h(full_name), "ph": _h(phone)})
    code = codes_mod._sign(db, tenant_id, "delegate", did)
    db.execute(
        "UPDATE va_delegates SET credential_code = :c WHERE id = :id",
        {"c": code, "id": did})
    return {"delegate_id": did, "credential_code": code, "replayed": False}


def revoke_delegate(db: Database, *, tenant_id: str,
                    delegate_id: str) -> dict[str, Any]:
    n = db.execute(
        "UPDATE va_delegates SET status = 'revoked'"
        " WHERE id = :id AND tenant_id = :t AND voted_at IS NULL",
        {"id": delegate_id, "t": tenant_id})
    if not n:
        raise HTTPException(
            status_code=409,
            detail="delegate not found or already voted — ballot stands")
    return {"delegate_id": delegate_id, "status": "revoked"}


def cast_ballot(db: Database, *, tenant_id: str, election_id: str,
                credential_code: str, choice: str) -> dict[str, Any]:
    """One vote per credential; revoked delegates and closed elections
    reject; the choice is stored as a hash (ballot secrecy)."""
    el = db.query_one(
        "SELECT status FROM va_elections WHERE id = :id AND tenant_id = :t",
        {"id": election_id, "t": tenant_id})
    if not el:
        raise HTTPException(status_code=404, detail="election not found")
    if el["status"] != "open":
        raise HTTPException(status_code=409, detail="election is closed")
    d = db.query_one(
        "SELECT id, status, voted_at FROM va_delegates"
        " WHERE tenant_id = :t AND election_id = :e AND credential_code = :c",
        {"t": tenant_id, "e": election_id, "c": credential_code})
    if not d:
        raise HTTPException(status_code=403, detail="unknown credential")
    if d["status"] != "eligible":
        raise HTTPException(status_code=403, detail="credential revoked")
    if d["voted_at"]:
        raise HTTPException(status_code=409, detail="already voted")
    now = datetime.now(timezone.utc).isoformat()
    n = db.execute(
        "UPDATE va_delegates SET voted_at = :ts"
        " WHERE id = :id AND voted_at IS NULL",
        {"ts": now, "id": d["id"]})
    if not n:
        raise HTTPException(status_code=409, detail="already voted")
    bid = f"bal_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO va_ballots (id, tenant_id, election_id, delegate_id,"
        " choice_hash) VALUES (:id, :t, :e, :d, :ch)",
        {"id": bid, "t": tenant_id, "e": election_id, "d": d["id"],
         "ch": _h(choice)})
    outbox.emit(db, tenant_id=tenant_id, event_type="voting.ballot_cast",
                entity_id=bid, payload={"election_id": election_id})
    return {"ballot_id": bid, "receipt": _h(bid + now)}


def tally(db: Database, *, tenant_id: str, election_id: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT count(*) AS n FROM va_ballots"
        " WHERE tenant_id = :t AND election_id = :e",
        {"t": tenant_id, "e": election_id})
    return {"election_id": election_id, "ballots_cast": row["n"]}
