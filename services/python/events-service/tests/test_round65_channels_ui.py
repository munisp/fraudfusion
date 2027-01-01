"""Round 65 tests: WhatsApp channel, transparency page, modernized pages."""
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
from app import ratelimit  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events65"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    ratelimit.reset_for_tests()
    return TestClient(create_app())


def H(tenant="acme"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": "s1", "X-Staff-Role": "admin"}


def _wa(text, tenant="acme"):
    return {"tenant_id": tenant, "entry": [{"changes": [{"value": {
        "messages": [{"from": "234801", "type": "text",
                      "text": {"body": text}}]}}]}]}


def _sold_ticket_code(client):
    eid = client.post("/v1/events", headers=H(), json={
        "name": "E", "capacity": 100}).json()["event_id"]
    tid = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                      json={"count": 1, "unit_price_kobo": 100,
                            "idempotency_key": "r65-mint"}
                      ).json()["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                json={"owner_kyc_id": "b1", "idempotency_key": "r65-sell"})
    return client.post(f"/v1/tickets/{tid}:code", headers=H(),
                       json={}).json()["signed_code"]


class TestWhatsApp:
    def test_menu(self, client):
        r = client.post("/v1/whatsapp", json=_wa("hello")).json()
        assert r["handled"] == 1
        assert "verify FF1" in r["replies"][0]["text"]

    def test_verify_genuine_code(self, client):
        code = _sold_ticket_code(client)
        r = client.post("/v1/whatsapp", json=_wa(f"verify {code}")).json()
        assert "GENUINE" in r["replies"][0]["text"]

    def test_fake_code_rejected(self, client):
        r = client.post("/v1/whatsapp",
                        json=_wa("verify FF1.eyJ0biI6ImFjbWUifQ.ZmFrZQ")
                        ).json()
        assert "not a FraudFusion code" in r["replies"][0]["text"] \
               or "FAKE" in r["replies"][0]["text"]

    def test_merchant_standing(self, client):
        client.post("/v1/merchants", headers=H(), json={
            "name": "Balogun Fabrics", "stall_ref": "stall-42"})
        r = client.post("/v1/whatsapp", json=_wa("merchant stall-42")).json()
        assert "registered and active" in r["replies"][0]["text"]
        assert "Trust score" in r["replies"][0]["text"]

    def test_status_callbacks_ignored(self, client):
        body = {"entry": [{"changes": [{"value": {"statuses": [{}]}}]}]}
        r = client.post("/v1/whatsapp", json=body).json()
        assert r["handled"] == 0

    def test_webhook_handshake(self, client):
        r = client.get("/v1/whatsapp", params={
            "hub.challenge": "12345", "hub.verify_token": "anything"})
        assert r.status_code == 200 and r.text == "12345"


class TestPages:
    def test_transparency_page_served(self, client):
        r = client.get("/transparency")
        assert r.status_code == 200
        assert "/v1/public/transparency" in r.text

    def test_verify_page_modern(self, client):
        r = client.get("/verify")
        assert r.status_code == 200
        assert "--accent:#B08D3E" in r.text      # design system tokens
        assert "verdict-card" in r.text
        assert "server" in r.text.lower()

    def test_pay_page_modern_and_bound(self, client):
        r = client.get("/pay")
        assert r.status_code == 200
        assert "merchant_id" in r.text           # confirm flow has the id
        assert "report-wrong-merchant" in r.text

    def test_payee_lookup_returns_merchant_id(self, client):
        eid = client.post("/v1/events", headers=H(), json={
            "name": "E", "capacity": 100}).json()["event_id"]
        m = client.post("/v1/merchants", headers=H(), json={
            "name": "M", "stall_ref": "s-1"}).json()
        t = client.post("/v1/terminals", headers=H(), json={
            "serial": "POS-9", "settlement_account": "a-9"}).json()
        tid = t.get("terminal_id") or t.get("id")
        client.post(f"/v1/terminals/{tid}:bind", headers=H(), json={
            "merchant_id": m["merchant_id"], "event_id": eid})
        code = client.post(f"/v1/terminals/{tid}:payee-code",
                           headers=H()).json()["payee_code"]
        r = client.get("/v1/public/pay", params={"code": code}).json()
        assert r["merchant_id"] == m["merchant_id"]
