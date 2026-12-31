"""Round 50 tests: dedicated gate-scanner app (/gate page), event listing,
and gate:scan accepting any of internal serial / human serial / ticket id."""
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
    return Database(database_url=clone_migrated("events50"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _sold(client, batch="r50"):
    ev = client.post("/v1/events", headers=H(), json={
        "name": "Scanner Test Night", "venue": "Arena",
        "starts_at": "2027-06-01T18:00:00Z", "capacity": 100}).json()
    mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                       headers=H(), json={"count": 5, "unit_price_kobo": 1000,
                                          "idempotency_key": batch}).json()
    tid = mint["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
        "owner_kyc_id": "kyc-sc", "idempotency_key": f"sell-{batch}"})
    return ev["event_id"], tid


class TestGateScannerPage:
    def test_gate_page_served(self, client):
        r = client.get("/gate")
        assert r.status_code == 200
        assert "Gate Scanner" in r.text
        assert "BarcodeDetector" in r.text  # camera scanning
        assert "Ed25519" in r.text          # offline signature verify
        assert "offline pack" in r.text     # manifest + keys caching

    def test_health_for_net_probe(self, client):
        assert client.get("/health").status_code == 200


class TestEventListing:
    def test_list_events(self, client):
        ev_id, _ = _sold(client)
        lst = client.get("/v1/events", headers=H()).json()
        assert any(e["event_id"] == ev_id and e["name"] == "Scanner Test Night"
                   for e in lst["events"])


class TestGateScanIdentifiers:
    def test_scan_by_ticket_id(self, client):
        ev_id, tid = _sold(client)
        r = client.post(f"/v1/events/{ev_id}/gate:scan", headers=H(), json={
            "gate_id": "g1", "scans": [
                {"serial": tid, "client_scan_id": "scan-by-id-1"}]})
        assert r.status_code == 200 and r.json()["admitted"] == 1

    def test_scan_by_human_serial(self, client, db):
        ev_id, tid = _sold(client)
        row = db.query_one(
            "SELECT serial_human FROM ev_ticket_assets WHERE id = :id",
            {"id": tid})
        assert row["serial_human"]
        r = client.post(f"/v1/events/{ev_id}/gate:scan", headers=H(), json={
            "gate_id": "g1", "scans": [
                {"serial": row["serial_human"],
                 "client_scan_id": "scan-by-human-1"}]})
        assert r.status_code == 200 and r.json()["admitted"] == 1

    def test_scan_replay_safe(self, client):
        ev_id, tid = _sold(client)
        body = {"gate_id": "g1", "scans": [
            {"serial": tid, "client_scan_id": "scan-dup-1"}]}
        client.post(f"/v1/events/{ev_id}/gate:scan", headers=H(), json=body)
        r = client.post(f"/v1/events/{ev_id}/gate:scan", headers=H(), json=body)
        assert r.json()["duplicates"] == 1
