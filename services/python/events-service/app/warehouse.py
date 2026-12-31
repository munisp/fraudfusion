"""Warehouse & grain aggregation.

Intakes are merkle-sealed bag rosters (a swapped bag breaks the root);
withdrawals are dual-control — requester and approver must differ, and
stock can never go negative.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import outbox


def create_warehouse(db: Database, *, tenant_id: str, name: str,
                     location: str, capacity_bags: int) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id FROM wh_warehouses WHERE tenant_id = :t AND name = :n",
        {"t": tenant_id, "n": name})
    if existing:
        return {"warehouse_id": existing["id"], "replayed": True}
    wid = f"whs_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO wh_warehouses (id, tenant_id, name, location,"
        " capacity_bags) VALUES (:id, :t, :n, :l, :c)",
        {"id": wid, "t": tenant_id, "n": name, "l": location,
         "c": capacity_bags})
    return {"warehouse_id": wid, "replayed": False}


def stock(db: Database, tenant_id: str, warehouse_id: str) -> int:
    inn = db.query_one(
        "SELECT coalesce(sum(bags), 0) AS n FROM wh_intakes"
        " WHERE tenant_id = :t AND warehouse_id = :w",
        {"t": tenant_id, "w": warehouse_id})["n"]
    out = db.query_one(
        "SELECT coalesce(sum(bags), 0) AS n FROM wh_withdrawals"
        " WHERE tenant_id = :t AND warehouse_id = :w AND status = 'approved'",
        {"t": tenant_id, "w": warehouse_id})["n"]
    return int(inn) - int(out)


def intake(db: Database, *, tenant_id: str, warehouse_id: str,
           batch_key: str, commodity: str, grade: str | None,
           bag_ids: list[str]) -> dict[str, Any]:
    w = db.query_one(
        "SELECT capacity_bags FROM wh_warehouses"
        " WHERE id = :id AND tenant_id = :t",
        {"id": warehouse_id, "t": tenant_id})
    if not w:
        raise HTTPException(status_code=404, detail="warehouse not found")
    if not bag_ids:
        raise HTTPException(status_code=422, detail="no bags")
    if stock(db, tenant_id, warehouse_id) + len(bag_ids) > w["capacity_bags"]:
        raise HTTPException(status_code=409, detail="warehouse capacity full")
    existing = db.query_one(
        "SELECT merkle_root FROM wh_intakes WHERE tenant_id = :t"
        " AND warehouse_id = :w AND batch_key = :k",
        {"t": tenant_id, "w": warehouse_id, "k": batch_key})
    leaves = [hashlib.sha256(c.encode()).digest() for c in sorted(bag_ids)]
    lvl = leaves[:]
    while len(lvl) > 1:
        if len(lvl) % 2:
            lvl.append(lvl[-1])
        lvl = [hashlib.sha256(lvl[i] + lvl[i + 1]).digest()
               for i in range(0, len(lvl), 2)]
    root = lvl[0].hex()
    if existing:
        if existing["merkle_root"] != root:
            raise HTTPException(
                status_code=409,
                detail="batch key reused with a different bag roster")
        return {"batch_key": batch_key, "merkle_root": root,
                "replayed": True}
    db.execute(
        "INSERT INTO wh_intakes (id, tenant_id, warehouse_id, batch_key,"
        " commodity, grade, bags, bag_ids, merkle_root)"
        " VALUES (:id, :t, :w, :k, :c, :g, :b, :ids, :r)",
        {"id": f"int_{secrets.token_hex(10)}", "t": tenant_id,
         "w": warehouse_id, "k": batch_key, "c": commodity, "g": grade,
         "b": len(bag_ids), "ids": json.dumps(sorted(bag_ids)), "r": root})
    outbox.emit(db, tenant_id=tenant_id, event_type="warehouse.intake",
                entity_id=warehouse_id,
                payload={"batch_key": batch_key, "bags": len(bag_ids),
                         "commodity": commodity, "merkle_root": root})
    return {"batch_key": batch_key, "bags": len(bag_ids),
            "merkle_root": root, "replayed": False}


def request_withdrawal(db: Database, *, tenant_id: str, warehouse_id: str,
                       bags: int, reason: str,
                       requested_by: str) -> dict[str, Any]:
    if bags > stock(db, tenant_id, warehouse_id):
        raise HTTPException(status_code=409, detail="insufficient stock")
    wid = f"wdr_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO wh_withdrawals (id, tenant_id, warehouse_id, bags,"
        " reason, requested_by) VALUES (:id, :t, :w, :b, :r, :by)",
        {"id": wid, "t": tenant_id, "w": warehouse_id, "b": bags,
         "r": reason, "by": requested_by})
    return {"withdrawal_id": wid, "status": "requested"}


def decide_withdrawal(db: Database, *, tenant_id: str, withdrawal_id: str,
                      approve: bool, decided_by: str) -> dict[str, Any]:
    w = db.query_one(
        "SELECT warehouse_id, bags, requested_by, status FROM wh_withdrawals"
        " WHERE id = :id AND tenant_id = :t",
        {"id": withdrawal_id, "t": tenant_id})
    if not w:
        raise HTTPException(status_code=404, detail="withdrawal not found")
    if w["status"] != "requested":
        raise HTTPException(status_code=409,
                            detail=f"already '{w['status']}'")
    if w["requested_by"] == decided_by:
        raise HTTPException(
            status_code=403,
            detail="dual control: requester cannot approve own withdrawal")
    if approve and w["bags"] > stock(db, tenant_id, w["warehouse_id"]):
        raise HTTPException(status_code=409, detail="insufficient stock")
    status = "approved" if approve else "rejected"
    db.execute(
        "UPDATE wh_withdrawals SET status = :s, approved_by = :by,"
        " decided_at = :ts WHERE id = :id",
        {"s": status, "by": decided_by, "id": withdrawal_id,
         "ts": datetime.now(timezone.utc).isoformat()})
    outbox.emit(db, tenant_id=tenant_id,
                event_type=f"warehouse.withdrawal_{status}",
                entity_id=withdrawal_id,
                payload={"warehouse_id": w["warehouse_id"], "bags": w["bags"],
                         "decided_by": decided_by})
    return {"withdrawal_id": withdrawal_id, "status": status}
