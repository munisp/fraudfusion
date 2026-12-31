"""R7: bearer guard contract tests (shared shape for both services)."""

import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from auth_guard import BearerTokenMiddleware  # noqa: E402


def _run(app, path: str, auth: str | None = None) -> tuple[int, dict]:
    headers = []
    if auth is not None:
        headers.append((b"authorization", auth.encode()))
    scope = {"type": "http", "path": path, "headers": headers, "method": "GET"}
    status: list[int] = []
    body: list[bytes] = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(msg):
        if msg["type"] == "http.response.start":
            status.append(msg["status"])
        elif msg["type"] == "http.response.body":
            body.append(msg.get("body", b""))

    asyncio.run(app(scope, receive, send))
    return status[0], json.loads(b"".join(body) or b"{}")


async def _ok_app(scope, receive, send):
    body = b'{"ok": true}'
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", b"12")]})
    await send({"type": "http.response.body", "body": body})


class TestBearerGuard(unittest.TestCase):
    def test_health_exempt_even_unconfigured(self):
        app = BearerTokenMiddleware(_ok_app, token="")
        status, body = _run(app, "/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_unconfigured_fails_closed(self):
        app = BearerTokenMiddleware(_ok_app, token="")
        status, body = _run(app, "/api/v1/signals/shadow/ato")
        self.assertEqual(status, 503)
        self.assertIn("not configured", body["detail"])

    def test_missing_token_rejected(self):
        app = BearerTokenMiddleware(_ok_app, token="secret-token")
        status, _ = _run(app, "/api/v1/signals/shadow/ato")
        self.assertEqual(status, 401)

    def test_wrong_token_rejected(self):
        app = BearerTokenMiddleware(_ok_app, token="secret-token")
        status, _ = _run(app, "/api/v1/signals/shadow/ato",
                         auth="Bearer wrong")
        self.assertEqual(status, 401)

    def test_correct_token_passes(self):
        app = BearerTokenMiddleware(_ok_app, token="secret-token")
        status, body = _run(app, "/api/v1/signals/shadow/ato",
                            auth="Bearer secret-token")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_non_bearer_scheme_rejected(self):
        app = BearerTokenMiddleware(_ok_app, token="secret-token")
        status, _ = _run(app, "/api/v1/signals/shadow/ato",
                         auth="Basic secret-token")
        self.assertEqual(status, 401)

    def test_non_api_paths_unprotected(self):
        app = BearerTokenMiddleware(_ok_app, token="secret-token")
        status, _ = _run(app, "/docs")
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
