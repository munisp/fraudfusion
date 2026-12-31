"""Hospitality controls: deposit-bound tabs, single-use courier collection,
POS terminal registry, and product lot traceability.

Documented failure modes: fake payment receipt opens a room and an unpaid
bar tab; a courier collects goods against an unconfirmed order; a private
lookalike POS terminal diverts card payments; counterfeit or tampered
product lots reach customers.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------- tabs ----

def open_tab(db: Database, *, tenant_id: str, booking_ref: str,
             deposit_kobo: int, deposit_verified: bool) -> dict[str, Any]:
    """Open a guest tab. The tab limit equals the VERIFIED deposit — an
    unverified receipt (screenshot, forwarded alert) opens a tab with a
    zero limit, so goods cannot leave on unconfirmed money."""
    if deposit_kobo < 0:
        raise HTTPException(status_code=422, detail="deposit must be >= 0")
    limit = deposit_kobo if deposit_verified else 0
    tid = f"tab_{secrets.token_hex(12)}"
    try:
        db.execute(
            "INSERT INTO ev_tabs (id, tenant_id, booking_ref, deposit_kobo,"
            " deposit_verified, tab_limit_kobo) VALUES (:id, :t, :b, :d, :v, :l)",
            {"id": tid, "t": tenant_id, "b": booking_ref, "d": deposit_kobo,
             "v": deposit_verified, "l": limit})
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise HTTPException(status_code=409,
                                detail="a tab already exists for this booking")
        raise
    return {"tab_id": tid, "tab_limit_kobo": limit,
            "deposit_verified": deposit_verified, "status": "open"}


def verify_deposit(db: Database, *, tenant_id: str, tab_id: str) -> dict[str, Any]:
    """Mark the deposit verified (bank/processor record confirmed) — the tab
    limit rises to the deposit amount."""
    n = db.execute(
        "UPDATE ev_tabs SET deposit_verified = TRUE,"
        " tab_limit_kobo = deposit_kobo WHERE id = :id AND tenant_id = :t"
        " AND status = 'open'", {"id": tab_id, "t": tenant_id})
    if not n:
        raise HTTPException(status_code=404, detail="open tab not found")
    return {"tab_id": tab_id, "deposit_verified": True}


def charge_tab(db: Database, *, tenant_id: str, tab_id: str, outlet: str,
               amount_kobo: int, description: str = "") -> dict[str, Any]:
    """Charge an outlet against the tab. The limit is shared across
    kitchen/minibar/bar/takeaway by construction (single spent counter).
    Over-limit charges fail closed."""
    tab = db.query_one(
        "SELECT * FROM ev_tabs WHERE id = :id AND tenant_id = :t",
        {"id": tab_id, "t": tenant_id})
    if not tab:
        raise HTTPException(status_code=404, detail="tab not found")
    if tab["status"] != "open":
        raise HTTPException(status_code=409, detail="tab is closed")
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="amount must be positive")
    if tab["spent_kobo"] + amount_kobo > tab["tab_limit_kobo"]:
        raise HTTPException(
            status_code=409,
            detail=f"over tab limit: {tab['spent_kobo']}+{amount_kobo} > "
                   f"{tab['tab_limit_kobo']} kobo — take a verified payment "
                   "or a fresh authorization first")
    cid = f"chg_{secrets.token_hex(12)}"
    db.transact([
        ("INSERT INTO ev_tab_charges (id, tenant_id, tab_id, outlet,"
         " amount_kobo, description) VALUES (:id, :t, :tb, :o, :a, :d)",
         {"id": cid, "t": tenant_id, "tb": tab_id, "o": outlet,
          "a": amount_kobo, "d": description}),
        ("UPDATE ev_tabs SET spent_kobo = spent_kobo + :a"
         " WHERE id = :id AND spent_kobo + :a <= tab_limit_kobo",
         {"a": amount_kobo, "id": tab_id}),
    ])
    return {"charge_id": cid, "spent_kobo": tab["spent_kobo"] + amount_kobo,
            "remaining_kobo": tab["tab_limit_kobo"] - tab["spent_kobo"] - amount_kobo}


def get_tab(db: Database, *, tenant_id: str, tab_id: str) -> dict[str, Any]:
    tab = db.query_one(
        "SELECT * FROM ev_tabs WHERE id = :id AND tenant_id = :t",
        {"id": tab_id, "t": tenant_id})
    if not tab:
        raise HTTPException(status_code=404, detail="tab not found")
    charges = db.query(
        "SELECT id, outlet, amount_kobo, description, created_at"
        " FROM ev_tab_charges WHERE tab_id = :id ORDER BY created_at",
        {"id": tab_id})
    return {**tab, "charges": charges}


# ---------------------------------------------------------- collections ----

def create_collection(db: Database, *, tenant_id: str, order_ref: str,
                      order_paid: bool, collector_name: str,
                      items: str) -> dict[str, Any]:
    """Register a single-use collection record. UNPAID orders get a record
    but can never be collected against it — the record documents the
    attempt."""
    cid = f"col_{secrets.token_hex(12)}"
    try:
        db.execute(
            "INSERT INTO ev_collection_records (id, tenant_id, order_ref,"
            " order_paid, collector_name, items) VALUES (:id, :t, :o, :p, :c, :i)",
            {"id": cid, "t": tenant_id, "o": order_ref, "p": order_paid,
             "c": collector_name, "i": items})
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise HTTPException(status_code=409,
                                detail="a collection record already exists "
                                       "for this order")
        raise
    return {"collection_id": cid, "order_paid": order_paid, "used": False}


def use_collection(db: Database, *, tenant_id: str,
                   collection_id: str) -> dict[str, Any]:
    """Release goods against the record. Single-use: a second presentation
    fails closed. Unpaid orders fail closed."""
    rec = db.query_one(
        "SELECT * FROM ev_collection_records WHERE id = :id AND tenant_id = :t",
        {"id": collection_id, "t": tenant_id})
    if not rec:
        raise HTTPException(status_code=404, detail="collection record not found")
    if rec["used_at"]:
        raise HTTPException(status_code=409,
                            detail="collection record already used — "
                                   "goods were released once; duplicate "
                                   "release is blocked")
    if not rec["order_paid"]:
        raise HTTPException(status_code=409,
                            detail="order payment is not confirmed on our "
                                   "own records — goods cannot leave")
    db.execute(
        "UPDATE ev_collection_records SET used_at = :ts WHERE id = :id",
        {"ts": _utcnow(), "id": collection_id})
    return {"collection_id": collection_id, "released": True,
            "released_at": _utcnow()}


# ------------------------------------------------------------ terminals ----

def register_terminal(db: Database, *, tenant_id: str, serial: str,
                      settlement_account: str, label: str = "") -> dict[str, Any]:
    tid = f"pos_{secrets.token_hex(12)}"
    try:
        db.execute(
            "INSERT INTO ev_pos_terminals (id, tenant_id, serial,"
            " settlement_account, label) VALUES (:id, :t, :s, :a, :l)",
            {"id": tid, "t": tenant_id, "s": serial, "a": settlement_account,
             "l": label})
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise HTTPException(status_code=409,
                                detail="terminal serial already registered")
        raise
    return {"terminal_id": tid, "serial": serial}


def verify_terminal(db: Database, *, tenant_id: str, serial: str,
                    settlement_account: str) -> dict[str, Any]:
    """Verify a terminal presented for payment: registered AND settling to
    the expected account. A lookalike/private device fails both checks."""
    term = db.query_one(
        "SELECT * FROM ev_pos_terminals WHERE tenant_id = :t AND serial = :s",
        {"t": tenant_id, "s": serial})
    if not term:
        return {"serial": serial, "registered": False, "official": False,
                "detail": "unknown terminal serial — do not accept payment "
                          "from this device"}
    official = term["settlement_account"] == settlement_account
    return {"serial": serial, "registered": True, "official": official,
            "detail": ("terminal settles to the official account" if official
                       else "SETTLEMENT ACCOUNT MISMATCH — payment would not "
                            "reach the business")}


# ----------------------------------------------------------------- lots ----

def receive_lot(db: Database, *, tenant_id: str, product: str,
                lot_code: str, supplier_id: str, qty: int) -> dict[str, Any]:
    if qty < 1:
        raise HTTPException(status_code=422, detail="qty must be >= 1")
    lid = f"lot_{secrets.token_hex(12)}"
    try:
        db.execute(
            "INSERT INTO ev_lots (id, tenant_id, product, lot_code,"
            " supplier_id, qty_received) VALUES (:id, :t, :p, :l, :s, :q)",
            {"id": lid, "t": tenant_id, "p": product, "l": lot_code,
             "s": supplier_id, "q": qty})
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise HTTPException(status_code=409,
                                detail="lot already recorded for this product")
        raise
    return {"lot_id": lid, "status": "active"}


def _get_lot(db: Database, tenant_id: str, lot_id: str) -> dict:
    lot = db.query_one(
        "SELECT * FROM ev_lots WHERE id = :id AND tenant_id = :t",
        {"id": lot_id, "t": tenant_id})
    if not lot:
        raise HTTPException(status_code=404, detail="lot not found")
    return lot


def sell_from_lot(db: Database, *, tenant_id: str, lot_id: str,
                  qty: int) -> dict[str, Any]:
    """Sell units from a lot. Isolated/recalled lots fail closed (stop-sale).
    Stock arithmetic is enforced: sold never exceeds received - returned."""
    lot = _get_lot(db, tenant_id, lot_id)
    if lot["status"] != "active":
        raise HTTPException(
            status_code=409,
            detail=f"lot is {lot['status']} — STOP SALE. Isolate and trace, "
                   "do not sell")
    available = lot["qty_received"] - lot["qty_returned"] - lot["qty_isolated"] - lot["qty_sold"]
    if qty < 1 or qty > available:
        raise HTTPException(status_code=409,
                            detail=f"insufficient lot stock: {available} "
                                   "available")
    db.execute(
        "UPDATE ev_lots SET qty_sold = qty_sold + :q WHERE id = :id",
        {"q": qty, "id": lot_id})
    return {"lot_id": lot_id, "qty_sold": lot["qty_sold"] + qty}


def isolate_lot(db: Database, *, tenant_id: str, lot_id: str,
                qty: int | None = None) -> dict[str, Any]:
    """Stop-sale: isolate remaining units (or a subset) pending review."""
    lot = _get_lot(db, tenant_id, lot_id)
    remaining = lot["qty_received"] - lot["qty_returned"] - lot["qty_isolated"] - lot["qty_sold"]
    n = remaining if qty is None else qty
    if n < 1 or n > remaining:
        raise HTTPException(status_code=422,
                            detail=f"can isolate 1..{remaining} units")
    db.execute(
        "UPDATE ev_lots SET qty_isolated = qty_isolated + :q, status='isolated'"
        " WHERE id = :id", {"q": n, "id": lot_id})
    return {"lot_id": lot_id, "status": "isolated", "qty_isolated": n}


def trace_lot(db: Database, *, tenant_id: str, lot_id: str) -> dict[str, Any]:
    """Full accounting of a lot: received = sold + returned + isolated +
    unexplained. The unexplained figure is the investigation target."""
    lot = _get_lot(db, tenant_id, lot_id)
    accounted = lot["qty_sold"] + lot["qty_returned"] + lot["qty_isolated"]
    return {**lot,
            "qty_accounted": accounted,
            "qty_unexplained": lot["qty_received"] - accounted}
