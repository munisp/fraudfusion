"""Tests for the USSD / offline verification channel (Round 34, R8).

Africa's Talking session-menu format: CON keeps the session open, END ends it.
Embedded PostgreSQL; seeded kyc_requests rows drive the lookup path.
"""

from __future__ import annotations

import os
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from app.auth import Principal, get_current_principal
from app.db import Database, get_db, reset_db_for_tests
from app.identity import luhn_checksum_ok
from app.main import create_app
from app.ussd import _MENU, handle_menu
from embedded_pg import clone_migrated

CALLER = Principal(sub="ussd-ops", username="ops", roles={"kyc_operator"})
CALLER.tenant_id = "tenant-a"  # type: ignore[attr-defined]


def _valid_bvn() -> str:
    base = "2234567890"
    for d in range(10):
        candidate = base + str(d)
        if luhn_checksum_ok(candidate):
            return candidate
    raise AssertionError("no luhn-valid suffix found")


BVN = _valid_bvn()


@pytest.fixture()
def db(tmp_path):
    database = Database(database_url=clone_migrated("kyc"))
    yield database
    reset_db_for_tests(None)


@pytest.fixture()
def client(db):
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_principal] = lambda: CALLER
    return TestClient(app)


def make_request_id(client) -> str:
    resp = client.post("/api/v1/kyc/verify/basic", json={
        "customer_id": "ussd-cust-1", "bvn": BVN,
        "first_name": "Ngozi", "last_name": "Bello",
    })
    assert resp.status_code == 200, resp.text
    return resp.json()["request_id"]


def ussd(client, text: str, headers: dict | None = None):
    body = urlencode({
        "sessionId": "ATUid_test_session",
        "serviceCode": "*384*1#",
        "phoneNumber": "+2348012345678",
        "text": text,
    })
    return client.post("/api/v1/ussd/callback", content=body, headers={
        "Content-Type": "application/x-www-form-urlencoded",
        **(headers or {}),
    })


class TestMenuFlow:
    def test_main_menu(self, client):
        resp = ussd(client, "")
        assert resp.status_code == 200
        assert resp.text.startswith("CON ")
        assert "Check verification status" in resp.text

    def test_prompt_for_id(self, client):
        resp = ussd(client, "1")
        assert resp.text.startswith("CON ")
        assert "request ID" in resp.text

    def test_about(self, client):
        resp = ussd(client, "2")
        assert resp.text.startswith("END ")

    def test_invalid_option(self, client):
        resp = ussd(client, "9")
        assert resp.text.startswith("END ")
        assert "Invalid" in resp.text


class TestStatusLookup:
    def test_known_request_returns_decision(self, client):
        rid = make_request_id(client)
        resp = ussd(client, f"1*{rid}")
        assert resp.text.startswith("END ")
        assert rid in resp.text
        assert "Decision:" in resp.text and "Risk:" in resp.text

    def test_unknown_request(self, client):
        resp = ussd(client, f"1*{'f' * 32}")
        assert resp.text.startswith("END ")
        assert "No verification found" in resp.text

    def test_oversized_reference_rejected(self, db):
        reply = handle_menu(db, "1*" + "x" * 100)
        assert reply.startswith("END Invalid reference")

    def test_no_pii_in_response(self, client):
        rid = make_request_id(client)
        resp = ussd(client, f"1*{rid}")
        assert "Ngozi" not in resp.text and BVN not in resp.text


class TestGatewayToken:
    def test_token_enforced_when_configured(self, client, monkeypatch):
        monkeypatch.setenv("USSD_CALLBACK_TOKEN", "gateway-secret")
        denied = ussd(client, "")
        assert denied.status_code == 403
        allowed = ussd(client, "", headers={"X-Ussd-Token": "gateway-secret"})
        assert allowed.status_code == 200
        assert allowed.text.startswith("CON ")

    def test_open_when_unconfigured(self, client, monkeypatch):
        monkeypatch.delenv("USSD_CALLBACK_TOKEN", raising=False)
        assert ussd(client, "").status_code == 200
