"""Pharma / FMCG product registry.

Products register with their regulator number (e.g. NAFDAC). Physical units
ride the existing ev_lot_units signed codes — consumers "scratch and verify"
via /v1/units:verify, and clone patterns surface automatically when the same
unit is verified too many times. Recalls isolate every lot of the product.
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database


def register_product(db: Database, *, tenant_id: str, name: str,
                     regulator_no: str, manufacturer: str) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id, status FROM ph_products"
        " WHERE tenant_id = :t AND regulator_no = :r",
        {"t": tenant_id, "r": regulator_no})
    if existing:
        return {"product_id": existing["id"], "replayed": True,
                "status": existing["status"]}
    pid = f"prd_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ph_products (id, tenant_id, name, regulator_no,"
        " manufacturer) VALUES (:id, :t, :n, :r, :m)",
        {"id": pid, "t": tenant_id, "n": name, "r": regulator_no,
         "m": manufacturer})
    return {"product_id": pid, "replayed": False, "status": "active"}


def recall_product(db: Database, *, tenant_id: str,
                   product_id: str) -> dict[str, Any]:
    p = db.query_one(
        "SELECT name, status FROM ph_products"
        " WHERE id = :id AND tenant_id = :t",
        {"id": product_id, "t": tenant_id})
    if not p:
        raise HTTPException(status_code=404, detail="product not found")
    db.execute(
        "UPDATE ph_products SET status = 'recalled'"
        " WHERE id = :id", {"id": product_id})
    # isolate every lot registered under this product's name
    n = db.execute(
        "UPDATE ev_lots SET status = 'recalled'"
        " WHERE tenant_id = :t AND product = :p AND status = 'active'",
        {"t": tenant_id, "p": p["name"]})
    return {"product_id": product_id, "status": "recalled",
            "lots_isolated": n}


def product_status(db: Database, *, tenant_id: str,
                   regulator_no: str) -> dict[str, Any]:
    p = db.query_one(
        "SELECT id, name, status, manufacturer FROM ph_products"
        " WHERE tenant_id = :t AND regulator_no = :r",
        {"t": tenant_id, "r": regulator_no})
    if not p:
        return {"registered": False}
    return {"registered": True, "product_id": p["id"], "name": p["name"],
            "manufacturer": p["manufacturer"], "status": p["status"]}
