"""Round 59 tests: signed payee codes — server-rendered merchant identity,
venue scoping, wrong-merchant reporting, swap alerts."""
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
    return Database(database_url=clone_migrated("events59"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _bound_terminal(client, event_id=None):
    if event_id is None:
        event_id = client.post("/v1/events", headers=H(), json={
            "name": "Arena Night", "capacity": 5000}).json()["event_id"]
        _bound_terminal.last_event_id = event_id
    m = client.post("/v1/merchants", headers=H(), json={
        "name": "Balogun Fabrics", "stall_ref": "stall-42"}).json()
    t = client.post("/v1/terminals", headers=H(), json={
        "serial": "POS-001", "settlement_account": "acct-hash-1",
        "label": "Stall 42 POS"}).json()
    term_id = t.get("terminal_id") or t.get("id")
    client.post(f"/v1/terminals/{term_id}:bind", headers=H(), json={
        "merchant_id": m["merchant_id"], "event_id": event_id})
    return m["merchant_id"], term_id


class TestPayeeCodes:
    def test_lookup_renders_server_merchant_name(self, client):
        _, term_id = _bound_terminal(client)
        code = client.post(f"/v1/terminals/{term_id}:payee-code",
                           headers=H()).json()["payee_code"]
        assert code.startswith("FF1.")
        r = client.get("/v1/public/pay", params={"code": code}).json()
        assert r["verdict"] == "payee_ok"
        assert r["merchant_name"] == "Balogun Fabrics"
        assert r["stall_ref"] == "stall-42"

    def test_unbound_terminal_cannot_issue(self, client):
        t = client.post("/v1/terminals", headers=H(), json={
            "serial": "POS-002", "settlement_account": "acct-hash-2"}).json()
        term_id = t.get("terminal_id") or t.get("id")
        r = client.post(f"/v1/terminals/{term_id}:payee-code", headers=H())
        assert r.status_code == 409

    def test_venue_mismatch_rejected(self, client, db):
        _, term_id = _bound_terminal(client)
        code = client.post(f"/v1/terminals/{term_id}:payee-code",
                           headers=H()).json()["payee_code"]
        # fraudster rebinds the sticker context: move terminal to another event
        db.execute("UPDATE ev_pos_terminals SET event_id = 'evt-other'"
                   " WHERE id = :id", {"id": term_id})
        r = client.get("/v1/public/pay", params={"code": code}).json()
        assert r["verdict"] == "reject"
        assert "venue" in r["detail"]

    def test_forged_payee_code_rejected(self, client):
        forged = ("FF1.eyJ2IjoxLCJ0IjoicGF5ZWUiLCJ0biI6ImFjbWUiLCJpZCI6In"
                  "Bvc19mYWtlIiwibiI6IngiLCJrIjoiayJ9.ZmFrZQ")
        r = client.get("/v1/public/pay", params={"code": forged}).json()
        assert r["verdict"] == "reject"

    def test_confirm_and_wrong_merchant_report(self, client):
        m_id, term_id = _bound_terminal(client)
        code = client.post(f"/v1/terminals/{term_id}:payee-code",
                           headers=H()).json()["payee_code"]
        lk = client.get("/v1/public/pay", params={"code": code}).json()
        c = client.post("/v1/public/pay/confirm", json={
            "terminal_id": term_id, "merchant_id": m_id,
            "tenant_id": lk["tenant_id"], "amount_kobo": 500000}).json()
        assert c["status"] == "confirmed"
        client.post("/v1/public/pay/report-wrong-merchant", json={
            "terminal_id": term_id, "merchant_id": m_id,
            "tenant_id": "acme"})
        alerts = client.get(f"/v1/events/{_bound_terminal.last_event_id}/swap-alerts",
                            headers=H()).json()
        assert alerts["swap_suspects"][0]["reports"] == 1

    def test_pay_page_served(self, client):
        r = client.get("/pay")
        assert r.status_code == 200
        assert "server-verified merchant" in r.text
