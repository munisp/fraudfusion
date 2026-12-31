"""In-code bearer-token guard for doc-verification (Round 34, R7).

Identical contract to fraud-signals/auth_guard.py: /api/v1/* requires
Authorization: Bearer <DOC_INTEL_API_TOKEN>; unconfigured token fails
closed with 503; /health stays open. Defense-in-depth behind the APISIX
gateway's jwt-auth.
"""

from __future__ import annotations

import hmac
import json
import os

TOKEN_ENV = "DOC_INTEL_API_TOKEN"
PROTECTED_PREFIXES = ("/api/v1/",)
EXEMPT_PATHS = ("/health",)


class BearerTokenMiddleware:
    def __init__(self, app, token: str | None = None):
        self.app = app
        self._token = token if token is not None else os.environ.get(
            TOKEN_ENV, "").strip()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path in EXEMPT_PATHS or not path.startswith(PROTECTED_PREFIXES):
            await self.app(scope, receive, send)
            return
        if not self._token:
            await self._reply(send, 503,
                              f"service auth not configured ({TOKEN_ENV})")
            return
        headers = dict(scope.get("headers") or [])
        auth = headers.get(b"authorization", b"").decode(errors="replace")
        presented = auth[7:] if auth.lower().startswith("bearer ") else ""
        if not presented or not hmac.compare_digest(presented, self._token):
            await self._reply(send, 401, "bearer token required")
            return
        await self.app(scope, receive, send)

    @staticmethod
    async def _reply(send, status: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode()
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})
