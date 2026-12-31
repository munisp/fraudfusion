"""Round 42 tests: cross-vertical network sweeps and external registry
adapters (fail-closed)."""
from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402
from app.adapters import _subject_hash  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events42"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _person(client, ref, nin, name):
    return client.post("/v1/payroll/persons", headers=H(), json={
        "person_ref": ref, "identity_raw": nin, "full_name": name}).json()


class TestNetworkSweep:
    def test_identity_on_payroll_and_aid(self, client):
        _person(client, "P1", "NIN-X1", "Double Dipper")
        client.post("/v1/payroll/employments", headers=H(), json={
            "person_id": _person(client, "P1", "NIN-X1",
                                 "Double Dipper")["person_id"],
            "agency": "ministry", "role": "clerk",
            "salary_account_raw": "ACC-X1", "monthly_kobo": 100})
        client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": "NIN-X1", "full_name": "Double Dipper",
            "program": "cash-transfer", "wallet_ref": "W-X1"})
        r = client.post("/v1/network:sweep", headers=H()).json()
        assert r["new_alerts"] >= 1
        alerts = client.get("/v1/network/alerts", headers=H()).json()
        kinds = [a["kind"] for a in alerts["alerts"]]
        assert "identity_on_payroll_and_aid" in kinds

    def test_sweep_is_idempotent(self, client):
        _person(client, "P1", "NIN-X2", "Same Person")
        client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": "NIN-X2", "full_name": "Same Person",
            "program": "prog", "wallet_ref": "W-X2"})
        first = client.post("/v1/network:sweep", headers=H()).json()
        second = client.post("/v1/network:sweep", headers=H()).json()
        assert first["new_alerts"] >= 1
        assert second["new_alerts"] == 0  # no alert flooding

    def test_shared_wallet_ring(self, client):
        for i in range(3):
            client.post("/v1/aid/beneficiaries", headers=H(), json={
                "identity_raw": f"NIN-SW{i}", "full_name": f"Person {i}",
                "program": "prog", "wallet_ref": "RING-WALLET"})
        client.post("/v1/network:sweep", headers=H())
        alerts = client.get("/v1/network/alerts", headers=H()).json()
        sw = [a for a in alerts["alerts"] if a["kind"] == "shared_wallet"]
        assert sw and sw[0]["detail"]["beneficiaries"] == 3

    def test_bidder_owner_on_payroll(self, client):
        _person(client, "P1", "NIN-INS", "Insider Trader")
        client.post("/v1/procurement/bidders", headers=H(), json={
            "name": "ShellCo", "beneficial_owners": "Insider Trader"})
        client.post("/v1/network:sweep", headers=H())
        alerts = client.get("/v1/network/alerts", headers=H()).json()
        kinds = [a["kind"] for a in alerts["alerts"]]
        assert "bidder_owner_on_payroll" in kinds

    def test_revoked_credential_on_payroll(self, client):
        p = _person(client, "P1", "NIN-CRED", "Fake Graduate")
        inst = client.post("/v1/credentials/institutions", headers=H(),
                           json={"name": "Mill", "code": "MILL"}).json()
        client.post("/v1/credentials", headers=H(), json={
            "institution_id": inst["institution_id"],
            "credential_ref": "MILL-1", "holder_identity_raw": "NIN-CRED",
            "title": "B.Sc.", "year": 2020})
        client.post(
            f"/v1/credentials/institutions/{inst['institution_id']}:status",
            headers=H(), json={"status": "revoked"})
        client.post("/v1/network:sweep", headers=H())
        alerts = client.get("/v1/network/alerts", headers=H()).json()
        kinds = [a["kind"] for a in alerts["alerts"]]
        assert "revoked_credential_on_payroll" in kinds
        assert p["person_id"]

    def test_alert_lifecycle(self, client):
        _person(client, "P1", "NIN-LC", "Life Cycle")
        client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": "NIN-LC", "full_name": "Life Cycle",
            "program": "p", "wallet_ref": "W-LC"})
        client.post("/v1/network:sweep", headers=H())
        alerts = client.get("/v1/network/alerts?status=new",
                            headers=H()).json()
        aid = alerts["alerts"][0]["id"]
        r = client.post(f"/v1/network/alerts/{aid}:update", headers=H(),
                        json={"status": "acknowledged"})
        assert r.status_code == 200
        r2 = client.post(f"/v1/network/alerts/{aid}:update", headers=H(),
                         json={"status": "resolved"})
        assert r2.status_code == 200
        r3 = client.post(f"/v1/network/alerts/{aid}:update", headers=H(),
                         json={"status": "acknowledged"})
        assert r3.status_code == 409  # resolved is terminal


class _RegistryHandler(BaseHTTPRequestHandler):
    verified_subjects: set[str] = set()

    def do_GET(self):  # noqa: N802
        subj = self.path.rsplit("/", 1)[-1]
        body = {"verified": subj in self.verified_subjects,
                "detail": "registry lookup"}
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):  # silence
        pass


@pytest.fixture()
def registry_server():
    _RegistryHandler.verified_subjects = set()
    srv = HTTPServer(("127.0.0.1", 0), _RegistryHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


class TestAdapters:
    def test_fail_closed_without_source(self, client):
        r = client.post("/v1/integrations:check", headers=H(), json={
            "kind": "nin_bvn", "subject": "NIN-12345"}).json()
        assert r["verdict"] == "unavailable"  # never an assumed pass

    def test_confirmed_and_rejected(self, client, registry_server):
        client.post("/v1/integrations/sources", headers=H(), json={
            "kind": "nin_bvn", "name": "NIMC test", "base_url": registry_server})
        _RegistryHandler.verified_subjects.add(_subject_hash("NIN-GOOD"))
        ok = client.post("/v1/integrations:check", headers=H(), json={
            "kind": "nin_bvn", "subject": "NIN-GOOD"}).json()
        assert ok["verdict"] == "confirmed"
        bad = client.post("/v1/integrations:check", headers=H(), json={
            "kind": "nin_bvn", "subject": "NIN-BAD"}).json()
        assert bad["verdict"] == "rejected"

    def test_unreachable_registry_is_unavailable(self, client):
        client.post("/v1/integrations/sources", headers=H(), json={
            "kind": "sec", "name": "dead", "base_url": "http://127.0.0.1:1"})
        r = client.post("/v1/integrations:check", headers=H(), json={
            "kind": "sec", "subject": "SCHEME-1"}).json()
        assert r["verdict"] == "unavailable"

    def test_verdict_history_persisted(self, client, registry_server):
        client.post("/v1/integrations/sources", headers=H(), json={
            "kind": "land_authority", "name": "Lands",
            "base_url": registry_server})
        client.post("/v1/integrations:check", headers=H(), json={
            "kind": "land_authority", "subject": "TITLE-77"})
        client.post("/v1/integrations:check", headers=H(), json={
            "kind": "land_authority", "subject": "TITLE-77"})
        h = client.post("/v1/integrations:history", headers=H(),
                        json={"subject": "TITLE-77"}).json()
        assert h["count"] == 2  # every check leaves an evidence record

    def test_one_source_per_kind(self, client, registry_server):
        a = client.post("/v1/integrations/sources", headers=H(), json={
            "kind": "naicom", "name": "A", "base_url": registry_server}).json()
        b = client.post("/v1/integrations/sources", headers=H(), json={
            "kind": "naicom", "name": "B", "base_url": registry_server}).json()
        assert b["replayed"] is True and b["source_id"] == a["source_id"]
