"""Aid & subsidy distribution integrity.

Lessons encoded from documented failures (DRC list manipulation,
GiveDirectly staff-held SIMs, Anchor Borrower fake beneficiaries):
  * one identity = one beneficiary per program scope (dedup at write time)
  * money moves only to the beneficiary's OWN registered wallet — a
    staff-held wallet cannot receive a distribution line
  * distributions are idempotent; nobody is paid twice in one distribution
  * reconciliation compares expected vs paid vs returned per program
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database
from .payroll import hash_identity


def register_beneficiary(db: Database, *, tenant_id: str, identity_raw: str,
                         full_name: str, program: str,
                         wallet_ref: str) -> dict[str, Any]:
    ihash = hash_identity(identity_raw)
    existing = db.query_one(
        "SELECT id, program, status FROM iv_beneficiaries"
        " WHERE tenant_id = :t AND identity_hash = :h",
        {"t": tenant_id, "h": ihash})
    if existing:
        return {"beneficiary_id": existing["id"],
                "program": existing["program"],
                "status": existing["status"], "duplicate_identity": True}
    bid = f"ben_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_beneficiaries (id, tenant_id, identity_hash,"
        " full_name, program, wallet_ref) VALUES (:id, :t, :h, :n, :p, :w)",
        {"id": bid, "t": tenant_id, "h": ihash, "n": full_name,
         "p": program, "w": wallet_ref})
    return {"beneficiary_id": bid, "program": program, "status": "verified",
            "duplicate_identity": False}


def create_distribution(db: Database, *, tenant_id: str, program: str,
                        idempotency_key: str) -> dict[str, Any]:
    replay = db.query_one(
        "SELECT id, status FROM iv_distributions"
        " WHERE tenant_id = :t AND idempotency_key = :k",
        {"t": tenant_id, "k": idempotency_key})
    if replay:
        return {"distribution_id": replay["id"], "status": replay["status"],
                "replayed": True}
    did = f"dst_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_distributions (id, tenant_id, program,"
        " idempotency_key) VALUES (:id, :t, :p, :k)",
        {"id": did, "t": tenant_id, "p": program, "k": idempotency_key})
    return {"distribution_id": did, "status": "open", "replayed": False}


def pay_beneficiary(db: Database, *, tenant_id: str, distribution_id: str,
                    beneficiary_id: str, amount_kobo: int,
                    destination_wallet: str) -> dict[str, Any]:
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="amount must be positive")
    dist = db.query_one(
        "SELECT status, program FROM iv_distributions"
        " WHERE id = :id AND tenant_id = :t",
        {"id": distribution_id, "t": tenant_id})
    if not dist:
        raise HTTPException(status_code=404, detail="distribution not found")
    if dist["status"] != "open":
        raise HTTPException(status_code=409, detail="distribution reconciled")
    ben = db.query_one(
        "SELECT wallet_ref, program, status FROM iv_beneficiaries"
        " WHERE id = :id AND tenant_id = :t",
        {"id": beneficiary_id, "t": tenant_id})
    if not ben:
        raise HTTPException(status_code=404, detail="beneficiary not found")
    if ben["status"] != "verified":
        raise HTTPException(status_code=409,
                            detail=f"beneficiary is '{ben['status']}'")
    if ben["program"] != dist["program"]:
        raise HTTPException(status_code=409,
                            detail="beneficiary not enrolled in this program")
    # The core anti-diversion control: funds only ever reach the wallet the
    # beneficiary registered at verification time.
    if destination_wallet != ben["wallet_ref"]:
        raise HTTPException(
            status_code=409,
            detail="destination wallet is not the beneficiary's registered "
                   "wallet — staff-held-wallet diversion pattern")
    existing = db.query_one(
        "SELECT id, status FROM iv_distribution_lines"
        " WHERE distribution_id = :d AND beneficiary_id = :b",
        {"d": distribution_id, "b": beneficiary_id})
    if existing:
        return {"line_id": existing["id"], "status": existing["status"],
                "replayed": True}
    lid = f"dln_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_distribution_lines (id, tenant_id, distribution_id,"
        " beneficiary_id, amount_kobo, paid_to_wallet)"
        " VALUES (:id, :t, :d, :b, :a, :w)",
        {"id": lid, "t": tenant_id, "d": distribution_id, "b": beneficiary_id,
         "a": amount_kobo, "w": destination_wallet})
    return {"line_id": lid, "status": "paid", "replayed": False}


def reconcile_distribution(db: Database, *, tenant_id: str,
                           distribution_id: str) -> dict[str, Any]:
    dist = db.query_one(
        "SELECT status, program FROM iv_distributions"
        " WHERE id = :id AND tenant_id = :t",
        {"id": distribution_id, "t": tenant_id})
    if not dist:
        raise HTTPException(status_code=404, detail="distribution not found")
    totals = db.query_one(
        "SELECT count(*) AS lines,"
        " coalesce(sum(amount_kobo), 0) AS paid_kobo"
        " FROM iv_distribution_lines WHERE distribution_id = :d"
        " AND status = 'paid'", {"d": distribution_id})
    expected = db.query_one(
        "SELECT count(*) AS n FROM iv_beneficiaries"
        " WHERE tenant_id = :t AND program = :p AND status = 'verified'",
        {"t": tenant_id, "p": dist["program"]})
    updated = db.execute(
        "UPDATE iv_distributions SET status = 'reconciled'"
        " WHERE id = :id AND status = 'open'", {"id": distribution_id})
    return {
        "distribution_id": distribution_id,
        "status": "reconciled" if updated else dist["status"],
        "expected_beneficiaries": expected["n"],
        "paid_lines": totals["lines"],
        "paid_kobo": totals["paid_kobo"],
        "unpaid_beneficiaries": max(0, expected["n"] - totals["lines"]),
    }
