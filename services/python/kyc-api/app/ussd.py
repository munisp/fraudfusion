"""USSD / offline verification channel (Round 34, R8).

Field agents and SMB staff in low-bandwidth environments (2G feature phones,
no data bundle) cannot open a console or call a REST API. USSD works on every
GSM handset with zero install, so this module exposes the verification-status
query as a session-menu callback in the Africa's Talking gateway format:

    POST /api/v1/ussd/callback
    Content-Type: application/x-www-form-urlencoded
    sessionId=…&serviceCode=*384*1%23&phoneNumber=%2B234…&text=1*abc123…

Responses are plain text prefixed `CON ` (keep session open) or `END `
(terminate). The gateway renders them directly on the handset.

Menu:
    ""        → main menu
    "1"       → prompt for the verification request id
    "1*<id>"  → status lookup against kyc_requests
    "2"       → about

Security contract:
  * Lookups are by full request id only (unguessable uuid hex) and return
    decision/risk metadata — never customer PII.
  * If USSD_CALLBACK_TOKEN is configured, the gateway must send it as the
    X-Ussd-Token header; a mismatch is rejected 403. When the variable is
    unset the channel is open, matching Africa's Talking's unsigned default —
    documented rather than silently enforced.
  * Body parsing is dependency-free (no python-multipart requirement).
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import parse_qsl

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

from app.db import Database, get_db

router = APIRouter()

_TOKEN_ENV = "USSD_CALLBACK_TOKEN"

_MENU = (
    "CON FraudFusion Agent Verify\n"
    "1. Check verification status\n"
    "2. About"
)
_PROMPT_ID = "CON Enter the verification request ID (from your dashboard):"
_ABOUT = (
    "END FraudFusion offline channel. Agents can check KYC verification "
    "decisions by reference number on any phone — no internet required."
)


def _check_gateway_token(request: Request) -> None:
    expected = os.environ.get(_TOKEN_ENV, "").strip()
    if not expected:
        return  # unsigned channel — Africa's Talking default
    import hmac

    presented = request.headers.get("X-Ussd-Token", "")
    if not hmac.compare_digest(presented, expected):
        raise HTTPException(status_code=403, detail="invalid gateway token")


async def _form(request: Request) -> dict[str, str]:
    raw = (await request.body()).decode("utf-8", errors="replace")
    return dict(parse_qsl(raw, keep_blank_values=True))


def _lookup_status(db: Database, request_id: str) -> str:
    rid = request_id.strip()
    if not rid or len(rid) > 64:
        return "END Invalid reference. Dial again and enter the full request ID."
    row: dict[str, Any] | None = db.query_one(
        "SELECT id, level, decision, risk_level, created_at"
        " FROM kyc_requests WHERE id = :id",
        {"id": rid})
    if row is None:
        return f"END No verification found for reference {rid}."
    return (
        f"END Verification {rid}\n"
        f"Decision: {row['decision']}\n"
        f"Risk: {row['risk_level']}\n"
        f"Level: {row['level']}\n"
        f"Date: {str(row['created_at'])[:10]}"
    )


def handle_menu(db: Database, text: str) -> str:
    """Pure menu state machine — separated for direct unit testing."""
    parts = [p for p in text.split("*") if p != ""]
    if not parts:
        return _MENU
    if parts[0] == "1":
        if len(parts) == 1:
            return _PROMPT_ID
        return _lookup_status(db, parts[1])
    if parts[0] == "2":
        return _ABOUT
    return "END Invalid option."


@router.post("/api/v1/ussd/callback", response_class=PlainTextResponse)
async def ussd_callback(request: Request,
                        db: Database = Depends(get_db)) -> PlainTextResponse:
    _check_gateway_token(request)
    form = await _form(request)
    # Africa's Talking posts sessionId / serviceCode / phoneNumber / text.
    return PlainTextResponse(handle_menu(db, form.get("text", "")))
