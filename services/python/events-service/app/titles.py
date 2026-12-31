"""Title & collateral registry — forged land documents and double pledging.

A title is authentic iff the presented document hash matches the hash the
land authority registered. A title can secure at most ONE active loan —
the Anchor Borrower failure mode (fake collateral documents + the same
land pledged to multiple lenders) is blocked at write time.
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database


def register_title(db: Database, *, tenant_id: str, title_ref: str,
                   parcel_ref: str, owner_name: str,
                   doc_hash: str) -> dict[str, Any]:
    if len(doc_hash) < 16:
        raise HTTPException(status_code=422,
                            detail="document hash required (min 16 chars)")
    existing = db.query_one(
        "SELECT id, status FROM iv_titles"
        " WHERE tenant_id = :t AND title_ref = :r",
        {"t": tenant_id, "r": title_ref})
    if existing:
        return {"title_id": existing["id"], "status": existing["status"],
                "replayed": True}
    tid = f"ttl_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_titles (id, tenant_id, title_ref, parcel_ref,"
        " owner_name, doc_hash) VALUES (:id, :t, :r, :p, :o, :h)",
        {"id": tid, "t": tenant_id, "r": title_ref, "p": parcel_ref,
         "o": owner_name, "h": doc_hash})
    return {"title_id": tid, "status": "valid", "replayed": False}


def verify_title(db: Database, *, tenant_id: str, title_ref: str,
                 presented_doc_hash: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT doc_hash, owner_name, parcel_ref, status FROM iv_titles"
        " WHERE tenant_id = :t AND title_ref = :r",
        {"t": tenant_id, "r": title_ref})
    if not row:
        return {"verdict": "not_found",
                "detail": "no such registered title — treat as unverified"}
    if row["status"] != "valid":
        return {"verdict": "revoked", "detail": "title has been revoked"}
    if row["doc_hash"] != presented_doc_hash:
        return {"verdict": "forged",
                "detail": "document hash does not match the registry — "
                          "the presented document is not the registered one"}
    return {"verdict": "authentic", "owner": row["owner_name"],
            "parcel_ref": row["parcel_ref"]}


def pledge_collateral(db: Database, *, tenant_id: str, title_id: str,
                      lender: str, loan_ref: str,
                      presented_doc_hash: str) -> dict[str, Any]:
    title = db.query_one(
        "SELECT doc_hash, title_ref, status FROM iv_titles"
        " WHERE id = :id AND tenant_id = :t",
        {"id": title_id, "t": tenant_id})
    if not title:
        raise HTTPException(status_code=404, detail="title not found")
    # Collateral is re-verified at disbursement time — the exact step the
    # ₦2bn Anchor Borrower fraud skipped.
    if title["status"] != "valid":
        raise HTTPException(status_code=409, detail="title is revoked")
    if title["doc_hash"] != presented_doc_hash:
        raise HTTPException(
            status_code=409,
            detail="collateral document failed registry verification — "
                   "possible forged title")
    replay = db.query_one(
        "SELECT id, status FROM iv_collateral"
        " WHERE tenant_id = :t AND loan_ref = :l",
        {"t": tenant_id, "l": loan_ref})
    if replay:
        return {"collateral_id": replay["id"], "status": replay["status"],
                "replayed": True}
    clash = db.query_one(
        "SELECT loan_ref, lender FROM iv_collateral"
        " WHERE tenant_id = :t AND title_id = :ti AND status = 'pledged'",
        {"t": tenant_id, "ti": title_id})
    if clash:
        raise HTTPException(
            status_code=409,
            detail=f"title already pledged to '{clash['lender']}' "
                   f"(loan {clash['loan_ref']}) — double-pledge blocked")
    cid = f"col_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_collateral (id, tenant_id, title_id, lender,"
        " loan_ref) VALUES (:id, :t, :ti, :l, :lr)",
        {"id": cid, "t": tenant_id, "ti": title_id, "l": lender,
         "lr": loan_ref})
    return {"collateral_id": cid, "status": "pledged", "replayed": False}


def release_collateral(db: Database, *, tenant_id: str,
                       collateral_id: str) -> dict[str, Any]:
    updated = db.execute(
        "UPDATE iv_collateral SET status = 'released'"
        " WHERE id = :id AND tenant_id = :t AND status = 'pledged'",
        {"id": collateral_id, "t": tenant_id})
    if updated == 0:
        raise HTTPException(status_code=409,
                            detail="collateral not pledged (or not found)")
    return {"collateral_id": collateral_id, "status": "released"}
