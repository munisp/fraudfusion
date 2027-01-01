"""WhatsApp verification channel (Round 65).

WhatsApp is where commerce already happens in low-trust markets — the
channel trust flows through. This is a WhatsApp Cloud API webhook:

  GET  /v1/whatsapp   — webhook verification (hub.challenge)
  POST /v1/whatsapp   — inbound messages -> text replies

Commands (case-insensitive):
  verify FF1.…        — ticket / product / payee / receipt verdict
  receipt FF1.…       — fake-alert defense for merchants
  merchant stall-42   — merchant standing + reputation band
  agent agt_…         — trust agent's public card
  menu                — command list

Every lookup feeds the transparency metrics and the outbox, like USSD.
Replies always carry deep links to /verify and /pay so richer detail is
one tap away on the PWA.
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from .db import Database
from . import codes as codes_mod
from . import metrics
from . import outbox
from . import reputation as reputation_mod
from . import agents as agents_mod

_MENU = (
    "FraudFusion ✅\n"
    "Send one of:\n"
    "• *verify FF1.…* — check a ticket, product or payee code\n"
    "• *receipt FF1.…* — confirm a payment really landed\n"
    "• *merchant <stall ref>* — check a trader's standing\n"
    "• *agent <agent id>* — see a trust agent's record\n"
    "• *menu* — show this again")

_VERDICT_LINE = {
    "admit": "✅ GENUINE — admission allowed.",
    "genuine": "✅ GENUINE — signature verified.",
    "payee_ok": "✅ VERIFIED PAYEE.",
    "already_scanned": "⚠️ ALREADY USED — this ticket was scanned before.",
    "not_sold_yet": "⚠️ NOT SOLD — issued but never sold.",
}


def _code_verdict(db: Database, code: str) -> str:
    try:
        _, body, _ = code.split(".")
        import json
        payload = json.loads(codes_mod._b64d(body))
        tenant = payload["tn"]
    except Exception:
        return ("❌ That is not a FraudFusion code. Check the characters"
                " and try again.")
    try:
        v = codes_mod.verify_code(db, tenant_id=tenant, code=code)
    except HTTPException:
        return "❌ That is not a FraudFusion code."
    metrics.bump(db, tenant_id=tenant, metric="verify.served")
    good = (v.get("signature") == "valid"
            and v.get("verdict") in ("admit", "genuine", "payee_ok"))
    metrics.bump(db, tenant_id=tenant,
                 metric="verify.genuine" if good else "verify.rejected")
    if v.get("signature") == "invalid":
        return ("🚫 FAKE CODE — do not pay, do not accept. "
                + v.get("detail", ""))
    line = _VERDICT_LINE.get(v.get("verdict"),
                             f"⚠️ {v.get('verdict', 'reject')}: "
                             + v.get("detail", ""))
    return f"{line}\n🔎 Full check: /verify?code={code[:48]}…"


def handle_message(db: Database, *, tenant_id: str, sender: str,
                   text: str) -> str:
    """Route one inbound WhatsApp message to a reply."""
    metrics.bump(db, tenant_id=tenant_id, metric="whatsapp.served")
    outbox.emit(db, tenant_id=tenant_id, event_type="whatsapp.message",
                entity_id=None, payload={"len": len(text or "")})
    parts = (text or "").strip().split(None, 1)
    if not parts:
        return _MENU
    cmd = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd in ("menu", "hi", "hello", "start", "help"):
        return _MENU
    if cmd in ("verify", "receipt"):
        if not arg:
            return "Send the code after the command, e.g. verify FF1.…"
        return _code_verdict(db, arg)
    if cmd == "merchant":
        if not arg:
            return "Send the merchant's stall reference, e.g. merchant stall-42"
        m = db.query_one(
            "SELECT id, name, status FROM ev_merchants"
            " WHERE tenant_id = :t AND stall_ref = :s",
            {"t": tenant_id, "s": arg})
        if not m:
            return f"❌ No merchant registered as '{arg}'."
        if m["status"] != "active":
            return f"🚫 {m['name']} is SUSPENDED — do not pay."
        rep = reputation_mod.merchant_reputation(db, tenant_id=tenant_id,
                                                 merchant_id=m["id"])
        return (f"✅ {m['name']} — registered and active.\n"
                f"Trust score: {rep['score']}/100 ({rep['band']}), "
                f"{rep['track_record']['verified_payments']} verified"
                " payments.")
    if cmd == "agent":
        if not arg:
            return "Send the agent id, e.g. agent agt_…"
        try:
            card = agents_mod.public_agent(db, tenant_id=tenant_id,
                                           agent_id=arg)
        except HTTPException:
            return "❌ Unknown trust agent."
        return (f"🤝 {card['name']} ({card.get('location') or 'community'}"
                f") — {card['status']}.\n"
                f"Verifications assisted: {card['verifications_assisted']},"
                f" endorsements: {card['endorsements']}.")
    return _MENU


def extract_messages(body: dict[str, Any]) -> list[dict[str, str]]:
    """Cloud API webhook payload -> [{from, text}] (empty for status
    callbacks and other non-message events)."""
    out: list[dict[str, str]] = []
    for entry in body.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            for msg in value.get("messages", []):
                if msg.get("type") == "text":
                    out.append({"from": msg.get("from", ""),
                                "text": msg.get("text", {}).get("body", "")})
    return out
