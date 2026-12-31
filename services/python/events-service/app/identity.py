"""Verified staff identity (Round 60 W1).

Previously X-Staff-Id / X-Staff-Role were raw headers — fine only if the
edge strips client-set headers perfectly, forever. Now privileged identity
comes from a signed internal identity token:

    ffid.<b64url(json claims)>.<b64url(hmac-sha256)>

Claims: {"staff_id", "role", "tenant", "exp"}.

Raw headers remain available ONLY when FF_DEV_HEADER_AUTH=1 (tests, local
dev). In any deployment without that flag, header spoofing is dead: the
signed token is the identity, and role claims travel inside the signature.

Tokens are HMAC-signed with FF_IDENTITY_SECRET (falling back to a value
derived from INTERNAL_API_TOKEN in dev/test) — the internal-token seam is
already the service's trust root, so this adds no new secret to manage.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

from fastapi import HTTPException


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _secret() -> bytes:
    s = os.environ.get("FF_IDENTITY_SECRET")
    if s:
        return s.encode()
    return hashlib.sha256(
        ("identity-derived:" + os.environ.get("INTERNAL_API_TOKEN", "dev")
         ).encode()).digest()


def issue_token(*, staff_id: str, role: str, tenant_id: str,
                ttl_seconds: int = 8 * 3600) -> str:
    if role not in ("staff", "manager", "admin"):
        raise HTTPException(status_code=422,
                            detail="role must be staff|manager|admin")
    if ttl_seconds <= 0 or ttl_seconds > 24 * 3600:
        raise HTTPException(status_code=422,
                            detail="ttl_seconds must be 1..86400")
    claims = {"staff_id": staff_id, "role": role, "tenant": tenant_id,
              "exp": int(time.time()) + ttl_seconds}
    body = _b64e(json.dumps(claims, separators=(",", ":")).encode())
    sig = _b64e(hmac.new(_secret(), body.encode(), hashlib.sha256).digest())
    return f"ffid.{body}.{sig}"


def verify_token(token: str, *, tenant_id: str) -> dict[str, Any]:
    """Fail-closed verification. Any problem -> 401, never a guess."""
    try:
        version, body, sig = token.split(".")
        if version != "ffid":
            raise ValueError
        expected = hmac.new(_secret(), body.encode(),
                            hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64d(sig)):
            raise ValueError
        claims = json.loads(_b64d(body))
    except (ValueError, KeyError, json.JSONDecodeError):
        raise HTTPException(status_code=401,
                            detail="invalid identity token")
    if int(claims.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401,
                            detail="identity token expired")
    if claims.get("tenant") != tenant_id:
        raise HTTPException(status_code=403,
                            detail="identity token is for another tenant")
    return claims


def header_auth_allowed() -> bool:
    """Raw X-Staff-* headers are a dev/test fallback, gated by env flag."""
    return os.environ.get("FF_DEV_HEADER_AUTH") == "1"
