"""Confidential whistleblowing — the highest-yield fraud detection channel
(ACFE 2024: tips account for 43% of initial detections).

Design rules (enforced in code, not policy):
- NO identity is collected or stored. No user id, no IP column, no session
  linkage. The reporter's only artifact is a passphrase they choose; we store
  its SHA-256 and they use it to check status anonymously.
- Routing bypasses the local supervisor chain (routed_to is a platform-level
  integrity reviewer role, never the subject area's manager).
- Status checks reveal status only — never reviewer notes — so a tip cannot
  be used to identify what investigators know.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database

CATEGORIES = {"theft", "collusion", "diversion", "safety", "other"}
AREAS = {"gate", "stockroom", "finance", "supplier", "other"}


def _hash(passphrase: str) -> str:
    return hashlib.sha256(passphrase.encode("utf-8")).hexdigest()


def submit_tip(db: Database, *, tenant_id: str, category: str,
               subject_area: str, body: str) -> dict[str, Any]:
    """Anonymous tip intake. Returns a one-time passphrase — the ONLY way to
    check status later. We cannot recover it; that is the point."""
    if category not in CATEGORIES:
        raise HTTPException(status_code=422,
                            detail=f"category must be one of {sorted(CATEGORIES)}")
    if subject_area not in AREAS:
        raise HTTPException(status_code=422,
                            detail=f"subject_area must be one of {sorted(AREAS)}")
    if len(body.strip()) < 20:
        raise HTTPException(status_code=422,
                            detail="please describe what you saw (min 20 chars)")
    tip_id = f"tip_{secrets.token_hex(12)}"
    passphrase = secrets.token_urlsafe(18)
    db.execute(
        "INSERT INTO ev_whistleblower_tips (id, tenant_id, category,"
        " subject_area, body, access_hash) VALUES (:id, :t, :c, :a, :b, :h)",
        {"id": tip_id, "t": tenant_id, "c": category, "a": subject_area,
         "b": body.strip(), "h": _hash(passphrase)})
    return {"tip_id": tip_id, "access_passphrase": passphrase,
            "note": "store this passphrase — it is the only way to check "
                    "status, and it cannot be recovered"}


def check_tip_status(db: Database, *, tenant_id: str, tip_id: str,
                     passphrase: str) -> dict[str, Any]:
    """Anonymous status check: status only, never reviewer notes."""
    tip = db.query_one(
        "SELECT status FROM ev_whistleblower_tips WHERE id = :id"
        " AND tenant_id = :t AND access_hash = :h",
        {"id": tip_id, "t": tenant_id, "h": _hash(passphrase)})
    if not tip:
        # 404 either way: no existence leak without the passphrase.
        raise HTTPException(status_code=404, detail="tip not found")
    return {"tip_id": tip_id, "status": tip["status"]}


def list_tips(db: Database, *, tenant_id: str,
              status: str | None = None) -> dict[str, Any]:
    """Reviewer queue (integrity_reviewer role at the gateway)."""
    if status:
        rows = db.query(
            "SELECT id, category, subject_area, body, status, created_at"
            " FROM ev_whistleblower_tips WHERE tenant_id = :t AND status = :s"
            " ORDER BY created_at", {"t": tenant_id, "s": status})
    else:
        rows = db.query(
            "SELECT id, category, subject_area, body, status, created_at"
            " FROM ev_whistleblower_tips WHERE tenant_id = :t"
            " ORDER BY created_at", {"t": tenant_id})
    return {"tips": rows}


def update_tip(db: Database, *, tenant_id: str, tip_id: str, status: str,
               reviewer_note: str, reviewer: str) -> dict[str, Any]:
    if status not in ("under_review", "corroborated", "closed_unfounded",
                      "closed_actioned"):
        raise HTTPException(status_code=422, detail="invalid status")
    n = db.execute(
        "UPDATE ev_whistleblower_tips SET status=:s, reviewer_note=:n,"
        " updated_at=now() WHERE id=:id AND tenant_id=:t",
        {"s": status, "n": reviewer_note, "id": tip_id, "t": tenant_id})
    if not n:
        raise HTTPException(status_code=404, detail="tip not found")
    return {"tip_id": tip_id, "status": status}
