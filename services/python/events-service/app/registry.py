"""Operator & policy verification — verify-before-you-pay trust registry.

Answers the two questions behind fake-insurer and fake-investment fraud:
  1. Is this operator licensed (NAICOM/SEC analogue)?
  2. Is this specific policy/scheme code real and currently valid?

Verdicts: valid / invalid_operator / lapsed_or_cancelled / not_registered.
Registering a policy under a suspended or revoked operator is refused at
write time, so bad data cannot enter the registry.
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database

_OPERATOR_TYPES = ("insurer", "investment", "vendor", "lender", "ngo")


def register_operator(db: Database, *, tenant_id: str, operator_type: str,
                      name: str, license_ref: str) -> dict[str, Any]:
    if operator_type not in _OPERATOR_TYPES:
        raise HTTPException(status_code=422, detail="invalid operator_type")
    existing = db.query_one(
        "SELECT id, status FROM iv_operators"
        " WHERE tenant_id = :t AND license_ref = :l",
        {"t": tenant_id, "l": license_ref})
    if existing:
        return {"operator_id": existing["id"], "status": existing["status"],
                "replayed": True}
    oid = f"opr_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_operators (id, tenant_id, operator_type, name,"
        " license_ref) VALUES (:id, :t, :ty, :n, :l)",
        {"id": oid, "t": tenant_id, "ty": operator_type, "n": name,
         "l": license_ref})
    return {"operator_id": oid, "status": "licensed", "replayed": False}


def set_operator_status(db: Database, *, tenant_id: str, operator_id: str,
                        status: str) -> dict[str, Any]:
    if status not in ("licensed", "suspended", "revoked"):
        raise HTTPException(status_code=422, detail="invalid status")
    row = db.execute(
        "UPDATE iv_operators SET status = :s"
        " WHERE id = :id AND tenant_id = :t",
        {"s": status, "id": operator_id, "t": tenant_id})
    if row == 0:
        raise HTTPException(status_code=404, detail="operator not found")
    if status != "licensed":
        # Suspension/revocation lapses every active policy atomically —
        # a fake operator's whole book becomes unpayable in one step.
        db.execute(
            "UPDATE iv_policies SET status = 'lapsed'"
            " WHERE operator_id = :id AND tenant_id = :t AND status = 'active'",
            {"id": operator_id, "t": tenant_id})
    return {"operator_id": operator_id, "status": status}


def register_policy(db: Database, *, tenant_id: str, operator_id: str,
                    policy_code: str, holder_name: str,
                    premium_kobo: int = 0) -> dict[str, Any]:
    op = db.query_one(
        "SELECT status FROM iv_operators WHERE id = :id AND tenant_id = :t",
        {"id": operator_id, "t": tenant_id})
    if not op:
        raise HTTPException(status_code=404, detail="operator not found")
    if op["status"] != "licensed":
        raise HTTPException(
            status_code=409,
            detail=f"operator is '{op['status']}' — cannot issue policies")
    existing = db.query_one(
        "SELECT id, status FROM iv_policies"
        " WHERE tenant_id = :t AND policy_code = :c",
        {"t": tenant_id, "c": policy_code})
    if existing:
        return {"policy_id": existing["id"], "status": existing["status"],
                "replayed": True}
    pid = f"pol_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_policies (id, tenant_id, operator_id, policy_code,"
        " holder_name, premium_kobo) VALUES (:id, :t, :o, :c, :h, :p)",
        {"id": pid, "t": tenant_id, "o": operator_id, "c": policy_code,
         "h": holder_name, "p": premium_kobo})
    return {"policy_id": pid, "status": "active", "replayed": False}


def verify_policy(db: Database, *, tenant_id: str,
                  policy_code: str) -> dict[str, Any]:
    pol = db.query_one(
        "SELECT p.status, p.holder_name, o.status AS op_status,"
        " o.name AS operator_name, o.operator_type"
        " FROM iv_policies p JOIN iv_operators o ON o.id = p.operator_id"
        " WHERE p.tenant_id = :t AND p.policy_code = :c",
        {"t": tenant_id, "c": policy_code})
    if not pol:
        return {"verdict": "not_registered",
                "detail": "no such policy code — likely a fake policy"}
    db.execute(
        "UPDATE iv_policies SET verify_count = verify_count + 1"
        " WHERE tenant_id = :t AND policy_code = :c",
        {"t": tenant_id, "c": policy_code})
    if pol["op_status"] != "licensed":
        return {"verdict": "invalid_operator",
                "detail": f"operator '{pol['operator_name']}' is "
                          f"{pol['op_status']}"}
    if pol["status"] != "active":
        return {"verdict": "lapsed_or_cancelled",
                "detail": f"policy status is '{pol['status']}'"}
    return {"verdict": "valid", "operator": pol["operator_name"],
            "holder": pol["holder_name"]}
