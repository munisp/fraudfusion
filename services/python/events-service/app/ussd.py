"""USSD verification channel (Round 64).

Feature phones run most transactions in low-trust markets — a smartphone-
only verifier excludes exactly the people most defrauded. This is an
Africa's-Talking-style webhook: the telco gateway POSTs sessionId,
phoneNumber and text; we answer plain text (CON = keep session, END = done).

Menu:
    1. Verify a ticket/product/payee code   (offline-grade verdict)
    2. Verify a payment receipt code        (fake-alert defense)
    3. Check a merchant's standing

Every lookup bumps the transparency metrics and emits an outbox event, so
USSD usage shows up on the public dashboard like every other channel.
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from .db import Database
from . import codes as codes_mod
from . import metrics
from . import outbox

_MENU = ("CON Welcome to FraudFusion\n"
         "1. Verify a ticket / product / payee code\n"
         "2. Verify a payment receipt\n"
         "3. Check a merchant's standing")


def _verdict_text(v: dict[str, Any]) -> str:
    verdict = v.get("verdict", "reject")
    if v.get("signature") == "invalid":
        return ("END FAKE CODE. Do not pay, do not accept. "
                "This code was not issued by this platform.")
    if verdict in ("admit", "genuine", "payee_ok"):
        return "END GENUINE. The signature verifies against the issuer."
    return f"END CAUTION — {verdict.replace('_', ' ')}. " \
           f"{v.get('detail', '')}".strip()


def handle_ussd(db: Database, *, session_id: str, phone: str,
                text: str, tenant_id: str) -> str:
    if not session_id:
        raise HTTPException(status_code=422, detail="sessionId required")
    parts = [p for p in (text or "").split("*") if p != ""]
    metrics.bump(db, tenant_id=tenant_id, metric="ussd.served")
    outbox.emit(db, tenant_id=tenant_id, event_type="ussd.session",
                entity_id=session_id, payload={"choice_path": text or ""})

    if not parts:
        return _MENU
    choice = parts[0]
    if choice not in ("1", "2", "3"):
        return "END Invalid option."

    if len(parts) == 1:
        prompt = {"1": "Paste the code (FF1.…):",
                  "2": "Paste the payment receipt code (FF1.…):",
                  "3": "Enter the merchant's stall reference:"}[choice]
        return f"CON {prompt}"

    arg = parts[1]
    if choice in ("1", "2"):
        code = arg
        try:
            _, body, _ = code.split(".")
            import json
            payload = json.loads(codes_mod._b64d(body))
            code_tenant = payload["tn"]
        except Exception:
            return "END That is not a FraudFusion code."
        try:
            v = codes_mod.verify_code(db, tenant_id=code_tenant, code=code)
        except HTTPException:
            return "END That is not a FraudFusion code." 
        metrics.bump(db, tenant_id=code_tenant, metric="verify.served")
        metrics.bump(
            db, tenant_id=code_tenant,
            metric="verify.genuine" if v.get("signature") == "valid"
                   and v.get("verdict") in ("admit", "genuine", "payee_ok")
                   else "verify.rejected")
        return _verdict_text(v)

    # choice 3: merchant standing by stall ref
    m = db.query_one(
        "SELECT name, status FROM ev_merchants"
        " WHERE tenant_id = :t AND stall_ref = :s",
        {"t": tenant_id, "s": arg})
    if not m:
        return "END Unknown merchant reference."
    if m["status"] != "active":
        return f"END {m['name']} is SUSPENDED — do not pay."
    return f"END {m['name']} is registered and active."
