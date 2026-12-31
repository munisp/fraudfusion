"""Credential verification — institution-signed digital certificates.

Answers the fake-degree problem: an employer presents a credential
reference; the platform answers valid / revoked / invalid_issuer /
not_found. Only accredited institutions can issue; revoking an institution
or a single credential flips its verification verdict instantly.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database
from .payroll import hash_identity


def sign_payload(institution_code: str, credential_ref: str,
                 holder_identity_raw: str, title: str, year: int) -> str:
    return hashlib.sha256(
        f"ff-cred:{institution_code}:{credential_ref}:"
        f"{hash_identity(holder_identity_raw)}:{title}:{year}".encode()
    ).hexdigest()


def register_institution(db: Database, *, tenant_id: str, name: str,
                         code: str) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id, status FROM iv_institutions"
        " WHERE tenant_id = :t AND code = :c",
        {"t": tenant_id, "c": code})
    if existing:
        return {"institution_id": existing["id"],
                "status": existing["status"], "replayed": True}
    iid = f"ins_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_institutions (id, tenant_id, name, code)"
        " VALUES (:id, :t, :n, :c)",
        {"id": iid, "t": tenant_id, "n": name, "c": code})
    return {"institution_id": iid, "status": "accredited",
            "replayed": False}


def set_institution_status(db: Database, *, tenant_id: str,
                           institution_id: str,
                           status: str) -> dict[str, Any]:
    if status not in ("accredited", "revoked"):
        raise HTTPException(status_code=422, detail="invalid status")
    updated = db.execute(
        "UPDATE iv_institutions SET status = :s"
        " WHERE id = :id AND tenant_id = :t",
        {"s": status, "id": institution_id, "t": tenant_id})
    if updated == 0:
        raise HTTPException(status_code=404, detail="institution not found")
    if status == "revoked":
        db.execute(
            "UPDATE iv_credentials SET status = 'revoked'"
            " WHERE institution_id = :id AND tenant_id = :t"
            " AND status = 'issued'", {"id": institution_id, "t": tenant_id})
    return {"institution_id": institution_id, "status": status}


def issue_credential(db: Database, *, tenant_id: str, institution_id: str,
                     credential_ref: str, holder_identity_raw: str,
                     title: str, year: int) -> dict[str, Any]:
    inst = db.query_one(
        "SELECT status, code FROM iv_institutions"
        " WHERE id = :id AND tenant_id = :t",
        {"id": institution_id, "t": tenant_id})
    if not inst:
        raise HTTPException(status_code=404, detail="institution not found")
    if inst["status"] != "accredited":
        raise HTTPException(
            status_code=409,
            detail="institution is revoked — cannot issue credentials")
    existing = db.query_one(
        "SELECT id, status FROM iv_credentials"
        " WHERE tenant_id = :t AND credential_ref = :r",
        {"t": tenant_id, "r": credential_ref})
    if existing:
        return {"credential_id": existing["id"],
                "status": existing["status"], "replayed": True}
    sig = sign_payload(inst["code"], credential_ref, holder_identity_raw,
                       title, year)
    cid = f"crd_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_credentials (id, tenant_id, institution_id,"
        " credential_ref, holder_identity_hash, title, year,"
        " signature_hash) VALUES (:id, :t, :i, :r, :h, :ti, :y, :s)",
        {"id": cid, "t": tenant_id, "i": institution_id, "r": credential_ref,
         "h": hash_identity(holder_identity_raw), "ti": title, "y": year,
         "s": sig})
    return {"credential_id": cid, "status": "issued",
            "signature_hash": sig, "replayed": False}


def verify_credential(db: Database, *, tenant_id: str,
                      credential_ref: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT c.status, c.title, c.year, c.signature_hash,"
        " i.status AS inst_status, i.name AS institution"
        " FROM iv_credentials c JOIN iv_institutions i"
        " ON i.id = c.institution_id"
        " WHERE c.tenant_id = :t AND c.credential_ref = :r",
        {"t": tenant_id, "r": credential_ref})
    if not row:
        return {"verdict": "not_found",
                "detail": "no such credential — treat as unverified"}
    if row["inst_status"] != "accredited":
        return {"verdict": "invalid_issuer",
                "detail": f"issuing institution '{row['institution']}' "
                          f"has been revoked"}
    if row["status"] != "issued":
        return {"verdict": "revoked",
                "detail": "credential has been revoked"}
    return {"verdict": "valid", "institution": row["institution"],
            "title": row["title"], "year": row["year"],
            "signature_hash": row["signature_hash"]}
