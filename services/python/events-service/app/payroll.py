"""Verified payroll registry — ghost-worker control as a continuous state.

Invariants enforced in SQL, not in policy documents:
  * one identity (hashed NIN/BVN) = one person record, ever
  * one person = at most ONE active employment across every agency
  * one salary account = exactly one active person
  * nobody is paid twice in a run; runs are idempotent and unique per period
  * retired/deceased persons cannot hold active employment, and a payroll
    run containing them blocks those lines instead of paying silently

Ghost detection is a query, not an annual audit: ghost_report() returns the
live list of anomalies at any moment.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database


def hash_identity(raw: str) -> str:
    """Deterministic identity hash — the service never stores raw NIN/BVN."""
    return hashlib.sha256(f"ff-identity:{raw.strip().lower()}".encode()).hexdigest()


def register_person(db: Database, *, tenant_id: str, person_ref: str,
                    identity_raw: str, full_name: str) -> dict[str, Any]:
    ihash = hash_identity(identity_raw)
    existing = db.query_one(
        "SELECT id, status FROM iv_payroll_persons"
        " WHERE tenant_id = :t AND identity_hash = :h",
        {"t": tenant_id, "h": ihash})
    if existing:
        return {"person_id": existing["id"], "status": existing["status"],
                "duplicate_identity": True}
    pid = f"per_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_payroll_persons (id, tenant_id, person_ref,"
        " identity_hash, full_name) VALUES (:id, :t, :r, :h, :n)",
        {"id": pid, "t": tenant_id, "r": person_ref, "h": ihash,
         "n": full_name})
    return {"person_id": pid, "status": "active", "duplicate_identity": False}


def update_person_status(db: Database, *, tenant_id: str, person_id: str,
                         status: str) -> dict[str, Any]:
    if status not in ("active", "retired", "deceased", "exited"):
        raise HTTPException(status_code=422, detail="invalid status")
    row = db.query_one(
        "SELECT id FROM iv_payroll_persons WHERE id = :id AND tenant_id = :t",
        {"id": person_id, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=404, detail="person not found")
    if status in ("retired", "deceased", "exited"):
        # Leaving the payroll terminates active employments atomically —
        # a ghost cannot keep collecting after a status event.
        db.transact([
            ("UPDATE iv_payroll_persons SET status = :s"
             " WHERE id = :id AND tenant_id = :t",
             {"s": status, "id": person_id, "t": tenant_id}),
            ("UPDATE iv_payroll_employments SET status = 'terminated'"
             " WHERE person_id = :id AND tenant_id = :t AND status = 'active'",
             {"id": person_id, "t": tenant_id}),
        ])
    else:
        db.execute(
            "UPDATE iv_payroll_persons SET status = :s"
            " WHERE id = :id AND tenant_id = :t",
            {"s": status, "id": person_id, "t": tenant_id})
    return {"person_id": person_id, "status": status}


def add_employment(db: Database, *, tenant_id: str, person_id: str,
                   agency: str, role: str, salary_account_raw: str,
                   monthly_kobo: int) -> dict[str, Any]:
    if monthly_kobo <= 0:
        raise HTTPException(status_code=422, detail="salary must be positive")
    person = db.query_one(
        "SELECT status FROM iv_payroll_persons"
        " WHERE id = :id AND tenant_id = :t",
        {"id": person_id, "t": tenant_id})
    if not person:
        raise HTTPException(status_code=404, detail="person not found")
    if person["status"] != "active":
        raise HTTPException(
            status_code=409,
            detail=f"person status is '{person['status']}' — cannot employ")
    acct = hashlib.sha256(
        f"ff-acct:{salary_account_raw.strip()}".encode()).hexdigest()
    # One-person-one-salary across agencies.
    clash = db.query_one(
        "SELECT id, agency FROM iv_payroll_employments"
        " WHERE tenant_id = :t AND person_id = :p AND status = 'active'",
        {"t": tenant_id, "p": person_id})
    if clash:
        raise HTTPException(
            status_code=409,
            detail=f"person already holds active employment at "
                   f"'{clash['agency']}' — multiple-salary pattern")
    acct_clash = db.query_one(
        "SELECT id, person_id FROM iv_payroll_employments"
        " WHERE tenant_id = :t AND salary_account_hash = :a"
        " AND status = 'active'",
        {"t": tenant_id, "a": acct})
    if acct_clash and acct_clash["person_id"] != person_id:
        raise HTTPException(
            status_code=409,
            detail="salary account already pays another person — "
                   "shared-account pattern")
    eid = f"emp_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_payroll_employments (id, tenant_id, person_id,"
        " agency, role, salary_account_hash, monthly_kobo)"
        " VALUES (:id, :t, :p, :ag, :r, :a, :m)",
        {"id": eid, "t": tenant_id, "p": person_id, "ag": agency, "r": role,
         "a": acct, "m": monthly_kobo})
    return {"employment_id": eid, "status": "active"}


def create_run(db: Database, *, tenant_id: str, period: str,
               idempotency_key: str) -> dict[str, Any]:
    replay = db.query_one(
        "SELECT id, status FROM iv_payroll_runs"
        " WHERE tenant_id = :t AND idempotency_key = :k",
        {"t": tenant_id, "k": idempotency_key})
    if replay:
        return {"run_id": replay["id"], "status": replay["status"],
                "replayed": True}
    period_clash = db.query_one(
        "SELECT id FROM iv_payroll_runs"
        " WHERE tenant_id = :t AND period = :p",
        {"t": tenant_id, "p": period})
    if period_clash:
        raise HTTPException(
            status_code=409,
            detail="a payroll run already exists for this period")
    rid = f"run_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_payroll_runs (id, tenant_id, period,"
        " idempotency_key) VALUES (:id, :t, :p, :k)",
        {"id": rid, "t": tenant_id, "p": period, "k": idempotency_key})
    # Snapshot every active employment into the run; lines whose person
    # has since left active status are born 'blocked', never 'pending'.
    db.execute(
        "INSERT INTO iv_payroll_lines (id, tenant_id, run_id,"
        " employment_id, amount_kobo, status)"
        " SELECT 'lin_' || md5(cast(random() as text)"
        " || cast(clock_timestamp() as text)),"
        " e.tenant_id, :r, e.id, e.monthly_kobo,"
        " CASE WHEN p.status = 'active' THEN 'pending' ELSE 'blocked' END"
        " FROM iv_payroll_employments e"
        " JOIN iv_payroll_persons p ON p.id = e.person_id"
        " WHERE e.tenant_id = :t AND e.status = 'active'",
        {"r": rid, "t": tenant_id})
    count = db.query_one(
        "SELECT count(*) AS n, count(*) FILTER (WHERE status = 'blocked')"
        " AS blocked FROM iv_payroll_lines WHERE run_id = :r",
        {"r": rid})
    return {"run_id": rid, "status": "draft", "replayed": False,
            "lines": count["n"], "blocked_lines": count["blocked"]}


def pay_run(db: Database, *, tenant_id: str, run_id: str) -> dict[str, Any]:
    run = db.query_one(
        "SELECT status FROM iv_payroll_runs WHERE id = :id AND tenant_id = :t",
        {"id": run_id, "t": tenant_id})
    if not run:
        raise HTTPException(status_code=404, detail="run not found")
    if run["status"] == "paid":
        return {"run_id": run_id, "status": "paid", "replayed": True}
    # Guarded transition: draft|verified -> paid; blocked lines stay blocked.
    db.transact([
        ("UPDATE iv_payroll_lines SET status = 'paid'"
         " WHERE run_id = :r AND status = 'pending'", {"r": run_id}),
        ("UPDATE iv_payroll_runs SET status = 'paid'"
         " WHERE id = :r AND status IN ('draft','verified')", {"r": run_id}),
    ])
    totals = db.query_one(
        "SELECT count(*) FILTER (WHERE status = 'paid') AS paid,"
        " count(*) FILTER (WHERE status = 'blocked') AS blocked,"
        " cast(coalesce(sum(amount_kobo) FILTER (WHERE status = 'paid'), 0)"
        " AS bigint) AS paid_kobo FROM iv_payroll_lines WHERE run_id = :r",
        {"r": run_id})
    return {"run_id": run_id, "status": "paid", **totals}


def ghost_report(db: Database, *, tenant_id: str) -> dict[str, Any]:
    """Continuous audit: every ghost pattern visible right now."""
    inactive_employed = db.query(
        "SELECT e.id AS employment_id, e.agency, p.status AS person_status"
        " FROM iv_payroll_employments e"
        " JOIN iv_payroll_persons p ON p.id = e.person_id"
        " WHERE e.tenant_id = :t AND e.status = 'active'"
        " AND p.status <> 'active'", {"t": tenant_id})
    blocked = db.query(
        "SELECT l.id, l.amount_kobo FROM iv_payroll_lines l"
        " JOIN iv_payroll_runs r ON r.id = l.run_id"
        " WHERE l.tenant_id = :t AND l.status = 'blocked'"
        " AND r.status <> 'paid'", {"t": tenant_id})
    return {
        "inactive_persons_with_active_employment": inactive_employed,
        "blocked_run_lines": blocked,
        "ghost_count": len(inactive_employed) + len(blocked),
    }
