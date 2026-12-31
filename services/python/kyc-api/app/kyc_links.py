"""No-code KYC links (Round 34, R5).

The KYC Web Links pattern, platform-native: a partner with zero integration
creates a link in the console; the customer opens it and completes a hosted
verification. Two surfaces:

  Management (scoped kyc_verify):
    POST /api/v1/kyc/links            — create; raw token returned ONCE
    GET  /api/v1/kyc/links            — list tenant's links
    POST /api/v1/kyc/links/{id}/revoke

  Hosted (public — the token IS the credential):
    GET  /api/v1/kyc/link-session/{token}   — resolve: level + remaining uses
    POST /api/v1/kyc/link-session/{token}/submit — record a submission,
        consumes one use, returns the request id for status polling

Security contract:
  * tokens are 32 random bytes hex; stored SHA-256 only (lookup by hash)
  * expiry, revocation, and use-count are enforced atomically (UPDATE …
    WHERE uses < max_uses AND not expired/revoked — a race cannot exceed
    the cap)
  * submissions run the SAME _run_verification pipeline as integrated
    traffic, under the link's tenant — no second-class codepath
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api_keys import principal_tenant, require_scope
from app.auth import Principal
from app.db import Database, get_db

router = APIRouter()

_DEFAULT_TTL_HOURS = 72


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class LinkCreate(BaseModel):
    level: str = Field(default="basic", pattern=r"^(basic|enhanced|premium)$")
    label: str = ""
    max_uses: int = Field(default=1, ge=1, le=1000)
    ttl_hours: int = Field(default=_DEFAULT_TTL_HOURS, ge=1, le=24 * 90)


class LinkSubmit(BaseModel):
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(min_length=1, max_length=100)
    bvn: str | None = None
    nin: str | None = None
    phone: str | None = None


def _row_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "link_id": row["id"],
        "level": row["level"],
        "label": row["label"],
        "max_uses": row["max_uses"],
        "uses": row["uses"],
        "remaining_uses": row["max_uses"] - row["uses"],
        "expires_at": str(row["expires_at"]),
        "revoked": row.get("revoked_at") is not None,
        "created_at": str(row["created_at"]),
    }


def _load_active(db: Database, token: str) -> dict[str, Any]:
    row = db.query_one("SELECT * FROM kyc_links WHERE token_hash = :h",
                       {"h": _hash(token)})
    if row is None:
        raise HTTPException(status_code=404, detail="link not found")
    if row.get("revoked_at") is not None:
        raise HTTPException(status_code=410, detail="link revoked")
    exp = row["expires_at"]
    if isinstance(exp, str):
        exp = datetime.fromisoformat(exp.replace("Z", "+00:00"))
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= _now():
        raise HTTPException(status_code=410, detail="link expired")
    return row


def register_routes(app) -> None:
    """Mounted by create_app (keeps main.py's diff to one line)."""
    app.include_router(router)


@router.post("/api/v1/kyc/links", status_code=201)
def create_link(body: LinkCreate,
                principal: Principal = Depends(require_scope("kyc_verify")),
                db: Database = Depends(get_db)) -> dict:
    tenant = principal_tenant(principal)
    token = secrets.token_hex(32)
    link_id = f"kyl_{secrets.token_hex(12)}"
    expires = _now() + timedelta(hours=body.ttl_hours)
    db.execute(
        "INSERT INTO kyc_links (id, tenant_id, token_hash, level, label,"
        " max_uses, uses, expires_at, created_by, created_at) VALUES"
        " (:id, :t, :h, :lvl, :lbl, :mu, 0, :exp, :by, :now)",
        {"id": link_id, "t": tenant, "h": _hash(token), "lvl": body.level,
         "lbl": body.label, "mu": body.max_uses, "exp": expires.isoformat(),
         "by": principal.sub, "now": _now().isoformat()})
    row = db.query_one("SELECT * FROM kyc_links WHERE id = :id", {"id": link_id})
    return {**_row_view(row), "token": token,
            "hosted_url": f"/kyc/start/{token}"}


@router.get("/api/v1/kyc/links")
def list_links(principal: Principal = Depends(require_scope("kyc_verify")),
               db: Database = Depends(get_db)) -> list[dict]:
    tenant = principal_tenant(principal)
    rows = db.query("SELECT * FROM kyc_links WHERE tenant_id = :t"
                    " ORDER BY created_at DESC", {"t": tenant})
    return [_row_view(r) for r in rows]


@router.post("/api/v1/kyc/links/{link_id}/revoke")
def revoke_link(link_id: str,
                principal: Principal = Depends(require_scope("kyc_verify")),
                db: Database = Depends(get_db)) -> dict:
    tenant = principal_tenant(principal)
    row = db.query_one("SELECT * FROM kyc_links WHERE id = :id", {"id": link_id})
    if row is None or row["tenant_id"] != tenant:
        raise HTTPException(status_code=404, detail="link not found")
    db.execute("UPDATE kyc_links SET revoked_at = :now WHERE id = :id",
               {"now": _now().isoformat(), "id": link_id})
    return {"link_id": link_id, "revoked": True}


# ------------------------- hosted (public) surface -------------------------

@router.get("/api/v1/kyc/link-session/{token}")
def resolve_link(token: str, db: Database = Depends(get_db)) -> dict:
    row = _load_active(db, token)
    view = _row_view(row)
    # Public view: no tenant internals beyond what the flow needs.
    return {"level": view["level"], "label": view["label"],
            "remaining_uses": view["remaining_uses"],
            "expires_at": view["expires_at"]}


@router.post("/api/v1/kyc/link-session/{token}/submit", status_code=201)
def submit_link(token: str, body: LinkSubmit,
                db: Database = Depends(get_db)) -> dict:
    row = _load_active(db, token)
    # Atomic use consumption: the UPDATE itself enforces the cap, so two
    # concurrent submissions cannot both pass when one use remains.
    consumed = db.execute(
        "UPDATE kyc_links SET uses = uses + 1 WHERE id = :id"
        " AND uses < max_uses AND revoked_at IS NULL"
        " AND expires_at > :now",
        {"id": row["id"], "now": _now().isoformat()})
    if not consumed:
        raise HTTPException(status_code=410,
                            detail="link has no remaining uses")
    # Run the standard verification pipeline under the link's tenant.
    from app.main import BasicKYCRequest, _run_verification  # local import: no cycle at module load

    payload = BasicKYCRequest(customer_id=f"link:{row['id']}",
                              first_name=body.first_name,
                              last_name=body.last_name,
                              bvn=body.bvn, nin=body.nin, phone=body.phone)
    principal = Principal(sub=f"kyc_link:{row['id']}",
                          username=f"link:{row['label'] or row['id']}",
                          roles=set())
    principal.tenant_id = row["tenant_id"]  # type: ignore[attr-defined]
    result = _run_verification(db, principal, row["level"], payload)
    return {"request_id": result.request_id, "status": result.status,
            "level": row["level"]}
