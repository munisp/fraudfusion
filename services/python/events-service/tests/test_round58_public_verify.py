"""Round 58 tests: public verdict page + token-free verify oracle."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events58"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _sold_code(client):
    ev = client.post("/v1/events", headers=H(), json={
        "name": "Verify Night", "starts_at": "2027-06-01T18:00:00Z",
        "capacity": 10}).json()
    mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                       headers=H(), json={"count": 2, "unit_price_kobo": 500,
                                          "idempotency_key": "pv1"}).json()
    tid = mint["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
        "owner_kyc_id": "k", "idempotency_key": "pv-sell"})
    code = client.post(f"/v1/tickets/{tid}:code", headers=H()).json()[
        "signed_code"]
    return tid, code


class TestPublicVerify:
    def test_genuine_code_no_token_needed(self, client):
        _, code = _sold_code(client)
        r = client.get("/v1/public/verify", params={"code": code})
        assert r.status_code == 200
        assert r.json()["verdict"] == "admit"

    def test_forged_code_rejected(self, client):
        _sold_code(client)
        forged = ("FF1.eyJ2IjoxLCJ0IjoidGlja2V0IiwidG4iOiJhY21lIiwiaWQiOiJ0"
                  "a3RfZmFrZSIsIm4iOiJhYmMiLCJrIjoiayJ9.ZmFrZXNpZw")
        r = client.get("/v1/public/verify", params={"code": forged})
        assert r.status_code == 200
        assert r.json()["verdict"] == "reject"

    def test_malformed_code_422(self, client):
        r = client.get("/v1/public/verify", params={"code": "garbage"})
        assert r.status_code == 422

    def test_verify_page_served(self, client):
        r = client.get("/verify")
        assert r.status_code == 200
        assert "official ticket check" in r.text
        assert "/v1/public/verify" in r.text

    def test_page_renders_server_verdict_not_qr_content(self, client):
        html = client.get("/verify").text
        assert "never from the QR" in html  # anti-phishing design note
