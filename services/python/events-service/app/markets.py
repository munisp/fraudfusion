"""Market levy / revenue collection.

Collectors (hash-only identity) issue signed FF1 receipts to traders; levy
inspectors verify receipts offline with the public key — a collector with a
counterfeit receipt book fails signature verification on the spot. Revoked
receipts and deactivated collectors stop verifying immediately.
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database
from .voting import _h
from . import outbox


def create_market(db: Database, *, tenant_id: str, name: str,
                  lga: str) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id FROM mk_markets WHERE tenant_id = :t AND name = :n",
        {"t": tenant_id, "n": name})
    if existing:
        return {"market_id": existing["id"], "replayed": True}
    mid = f"mkt_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO mk_markets (id, tenant_id, name, lga)"
        " VALUES (:id, :t, :n, :l)",
        {"id": mid, "t": tenant_id, "n": name, "l": lga})
    return {"market_id": mid, "replayed": False}


def add_collector(db: Database, *, tenant_id: str, market_id: str,
                  full_name: str, phone: str) -> dict[str, Any]:
    m = db.query_one(
        "SELECT id FROM mk_markets WHERE id = :id AND tenant_id = :t",
        {"id": market_id, "t": tenant_id})
    if not m:
        raise HTTPException(status_code=404, detail="market not found")
    cid = f"col_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO mk_collectors (id, tenant_id, market_id, name_hash,"
        " phone_hash) VALUES (:id, :t, :m, :nh, :ph)",
        {"id": cid, "t": tenant_id, "m": market_id,
         "nh": _h(full_name), "ph": _h(phone)})
    return {"collector_id": cid}


def issue_receipt(db: Database, *, tenant_id: str, market_id: str,
                  collector_id: str, payer_ref: str,
                  amount_kobo: int) -> dict[str, Any]:
    c = db.query_one(
        "SELECT active FROM mk_collectors"
        " WHERE id = :id AND tenant_id = :t AND market_id = :m",
        {"id": collector_id, "t": tenant_id, "m": market_id})
    if not c:
        raise HTTPException(status_code=404, detail="collector not found")
    if not c["active"]:
        raise HTTPException(status_code=403, detail="collector deactivated")
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="amount must be > 0")
    rid = f"rcp_{secrets.token_hex(10)}"
    from . import codes as codes_mod
    code = codes_mod._sign(db, tenant_id, "receipt", rid,
                           extra={"ev": market_id, "p": int(amount_kobo)})
    db.execute(
        "INSERT INTO mk_levy_receipts (id, tenant_id, market_id,"
        " collector_id, payer_ref, amount_kobo, signed_code)"
        " VALUES (:id, :t, :m, :c, :p, :a, :s)",
        {"id": rid, "t": tenant_id, "m": market_id, "c": collector_id,
         "p": payer_ref, "a": amount_kobo, "s": code})
    outbox.emit(db, tenant_id=tenant_id,
                event_type="markets.receipt_issued", entity_id=rid,
                payload={"market_id": market_id, "collector_id": collector_id,
                         "amount_kobo": amount_kobo})
    return {"receipt_id": rid, "signed_code": code,
            "amount_kobo": amount_kobo}


def collections(db: Database, *, tenant_id: str,
                market_id: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT count(*) AS n, coalesce(sum(amount_kobo), 0) AS total"
        " FROM mk_levy_receipts"
        " WHERE tenant_id = :t AND market_id = :m AND NOT revoked",
        {"t": tenant_id, "m": market_id})
    return {"market_id": market_id, "receipts": row["n"],
            "collected_kobo": int(row["total"])}
