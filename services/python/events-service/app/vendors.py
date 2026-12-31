"""Vendor payment integrity — the anti fake-invoice control set.

Documented failure mode: a plausible invoice from a "vendor" that never
supplied the service (e.g. a $300k fake private-jet invoice).

Controls:
- A vendor must be KYB-verified (status supplied by the KYB engine) before
  a payable can be approved.
- Separation of duties: the submitter can never approve their own payable.
- Duplicate invoice guard: (tenant, vendor, invoice_ref) is unique.
- Payee account changes shortly before payment are flagged (payee_window
  check) — payment-diversion is the core of invoice fraud.
- A payable becomes 'paid' only with a payment attestation from the rail
  (settled webhook) — never on the strength of the invoice document.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone, timedelta
from typing import Any

from fastapi import HTTPException

from .db import Database

# Payee detail changed within this window before approval => hold for review.
PAYEE_CHANGE_HOLD_DAYS = 14


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def submit_payable(db: Database, *, tenant_id: str, vendor_id: str,
                   vendor_kyb_status: str, invoice_ref: str,
                   amount_kobo: int, payee_account: str,
                   submitted_by: str, idempotency_key: str,
                   payee_changed_at: str | None = None,
                   currency: str = "NGN") -> dict[str, Any]:
    if not invoice_ref.strip():
        raise HTTPException(status_code=422, detail="invoice_ref is required")
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="amount must be positive")

    replay = db.query_one(
        "SELECT id, state FROM ev_vendor_payables WHERE tenant_id = :t"
        " AND idempotency_key = :k", {"t": tenant_id, "k": idempotency_key})
    if replay:
        return {"payable_id": replay["id"], "state": replay["state"],
                "replayed": True}

    dup = db.query_one(
        "SELECT id FROM ev_vendor_payables WHERE tenant_id = :t"
        " AND vendor_id = :v AND invoice_ref = :r",
        {"t": tenant_id, "v": vendor_id, "r": invoice_ref})
    if dup:
        raise HTTPException(
            status_code=409,
            detail=f"duplicate invoice {invoice_ref!r} for this vendor "
                   f"(payable {dup['id']}) — possible invoice replay fraud")

    pid = f"pay_{secrets.token_hex(12)}"
    try:
        db.execute(
            "INSERT INTO ev_vendor_payables (id, tenant_id, vendor_id,"
            " vendor_kyb_status, invoice_ref, amount_kobo, currency,"
            " payee_account, payee_changed_at, submitted_by, idempotency_key)"
            " VALUES (:id, :t, :v, :kyb, :inv, :amt, :cur, :pa, :pc, :by, :k)",
            {"id": pid, "t": tenant_id, "v": vendor_id,
             "kyb": vendor_kyb_status, "inv": invoice_ref,
             "amt": amount_kobo, "cur": currency, "pa": payee_account,
             "pc": payee_changed_at, "by": submitted_by, "k": idempotency_key})
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise HTTPException(status_code=409,
                                detail="duplicate invoice or idempotency key")
        raise
    return {"payable_id": pid, "state": "submitted", "replayed": False}


def record_callback(db: Database, *, tenant_id: str, payable_id: str,
                    verifier: str, contact_source: str,
                    beneficiary_match: bool, decision: str) -> dict[str, Any]:
    """Record the out-of-band callback made after a payee detail change.
    contact_source must be 'on_file' — a number supplied only in the new
    message is exactly the attacker's channel."""
    if contact_source != "on_file":
        raise HTTPException(
            status_code=422,
            detail="contact_source must be 'on_file' — never verify through "
                   "a number supplied with the change request")
    p = db.query_one(
        "SELECT id FROM ev_vendor_payables WHERE id = :id AND tenant_id = :t",
        {"id": payable_id, "t": tenant_id})
    if not p:
        raise HTTPException(status_code=404, detail="payable not found")
    cid = f"cbk_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO ev_payee_callbacks (id, tenant_id, payable_id, verifier,"
        " contact_source, beneficiary_match, decision)"
        " VALUES (:id, :t, :p, :v, :c, :m, :d)",
        {"id": cid, "t": tenant_id, "p": payable_id, "v": verifier,
         "c": contact_source, "m": beneficiary_match, "d": decision})
    return {"callback_id": cid, "beneficiary_match": beneficiary_match}


def approve_payable(db: Database, *, tenant_id: str, payable_id: str,
                    approved_by: str) -> dict[str, Any]:
    """Approve for payment. SoD: approver != submitter. KYB must be
    'verified'. Recent payee-account change puts the payable on_hold instead
    of approving — the payment-diversion control. Lifting that hold requires
    a recorded callback with beneficiary_match = true."""
    p = db.query_one(
        "SELECT * FROM ev_vendor_payables WHERE id = :id AND tenant_id = :t",
        {"id": payable_id, "t": tenant_id})
    if not p:
        raise HTTPException(status_code=404, detail="payable not found")
    if p["state"] not in ("submitted", "on_hold"):
        raise HTTPException(status_code=409,
                            detail=f"payable is {p['state']}, not approvable")
    if p["submitted_by"] == approved_by:
        raise HTTPException(
            status_code=403,
            detail="separation of duties: submitter cannot approve")
    if p["vendor_kyb_status"] != "verified":
        raise HTTPException(
            status_code=409,
            detail=f"vendor KYB status is {p['vendor_kyb_status']!r}; "
                   "only 'verified' vendors are payable")

    if p["state"] == "on_hold":
        # The hold lifts only with a recorded, beneficiary-matching callback.
        cb = db.query_one(
            "SELECT id FROM ev_payee_callbacks WHERE tenant_id = :t"
            " AND payable_id = :p AND beneficiary_match = TRUE",
            {"t": tenant_id, "p": payable_id})
        if not cb:
            raise HTTPException(
                status_code=409,
                detail="payable is on_hold — record a beneficiary-matching "
                       "callback (contact_source='on_file') before approval")

    if p["payee_changed_at"] and p["state"] == "submitted":
        changed = datetime.fromisoformat(str(p["payee_changed_at"]))
        if changed.tzinfo is None:
            changed = changed.replace(tzinfo=timezone.utc)
        if _utcnow() - changed < timedelta(days=PAYEE_CHANGE_HOLD_DAYS):
            db.execute(
                "UPDATE ev_vendor_payables SET state='on_hold', updated_at=now()"
                " WHERE id = :id", {"id": payable_id})
            return {"payable_id": payable_id, "state": "on_hold",
                    "hold_reason": f"payee account changed within "
                                   f"{PAYEE_CHANGE_HOLD_DAYS} days — "
                                   "verify the change out-of-band before "
                                   "re-approving"}

    db.execute(
        "UPDATE ev_vendor_payables SET state='approved', approved_by=:by,"
        " updated_at=now() WHERE id = :id",
        {"by": approved_by, "id": payable_id})
    return {"payable_id": payable_id, "state": "approved"}


def reject_payable(db: Database, *, tenant_id: str, payable_id: str,
                   rejected_by: str, reason: str) -> dict[str, Any]:
    p = db.query_one(
        "SELECT * FROM ev_vendor_payables WHERE id = :id AND tenant_id = :t",
        {"id": payable_id, "t": tenant_id})
    if not p:
        raise HTTPException(status_code=404, detail="payable not found")
    if p["state"] in ("paid", "rejected"):
        raise HTTPException(status_code=409,
                            detail=f"payable is already {p['state']}")
    db.execute(
        "UPDATE ev_vendor_payables SET state='rejected', updated_at=now()"
        " WHERE id = :id", {"id": payable_id})
    return {"payable_id": payable_id, "state": "rejected", "reason": reason}


def attest_payment(db: Database, *, tenant_id: str, payable_id: str,
                   rail: str, rail_ref: str, settled_at: str,
                   attested_by: str) -> dict[str, Any]:
    """Record the rail's settled-status attestation and mark the payable
    paid. This is the ONLY path to 'paid' — an invoice PDF never is.
    Idempotent on (tenant, rail, rail_ref): a duplicate rail webhook is a
    replay, not a second payment."""
    p = db.query_one(
        "SELECT * FROM ev_vendor_payables WHERE id = :id AND tenant_id = :t",
        {"id": payable_id, "t": tenant_id})
    if not p:
        raise HTTPException(status_code=404, detail="payable not found")

    existing = db.query_one(
        "SELECT id, payable_id FROM ev_payment_attestations"
        " WHERE tenant_id = :t AND rail = :r AND rail_ref = :rr",
        {"t": tenant_id, "r": rail, "rr": rail_ref})
    if existing:
        if existing["payable_id"] != payable_id:
            raise HTTPException(
                status_code=409,
                detail="rail reference already attested to a DIFFERENT "
                       "payable — possible settlement replay attack")
        return {"attestation_id": existing["id"], "replayed": True,
                "payable_state": "paid"}

    if p["state"] != "approved":
        raise HTTPException(
            status_code=409,
            detail=f"payable is {p['state']}; only approved payables can be "
                   "attested as paid")

    aid = f"att_{secrets.token_hex(12)}"
    db.transact([
        ("INSERT INTO ev_payment_attestations (id, tenant_id, payable_id,"
         " rail, rail_ref, settled_at, attested_by)"
         " VALUES (:id, :t, :p, :r, :rr, :sa, :by)",
         {"id": aid, "t": tenant_id, "p": payable_id, "r": rail,
          "rr": rail_ref, "sa": settled_at, "by": attested_by}),
        ("UPDATE ev_vendor_payables SET state='paid', updated_at=now()"
         " WHERE id = :id AND state='approved'", {"id": payable_id}),
    ])
    return {"attestation_id": aid, "replayed": False, "payable_state": "paid"}
