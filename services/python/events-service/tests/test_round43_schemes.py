"""Round 43 tests: investment-scheme early warning (Ponzi signature)."""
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
    return Database(database_url=clone_migrated("events43"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _operator(client):
    return client.post("/v1/registry/operators", headers=H(), json={
        "operator_type": "investment", "name": "Legit Asset Mgmt",
        "license_ref": "SEC-001"}).json()


def _scheme(client, name, op=None, ret=None):
    body = {"name": name}
    if op:
        body["operator_id"] = op
    if ret is not None:
        body["promised_return_pct"] = ret
        body["promised_period_days"] = 30
    return client.post("/v1/schemes", headers=H(), json=body).json()


def _flow(client, sid, investor, kind, kobo):
    return client.post(f"/v1/schemes/{sid}/flows", headers=H(), json={
        "investor_ref": investor, "kind": kind, "amount_kobo": kobo})


class TestSchemeRegistry:
    def test_register_idempotent(self, client):
        a = _scheme(client, "CBEX")
        b = _scheme(client, "CBEX")
        assert b["replayed"] is True and b["scheme_id"] == a["scheme_id"]

    def test_unknown_operator_rejected(self, client):
        r = client.post("/v1/schemes", headers=H(), json={
            "name": "X", "operator_id": "opr_missing"})
        assert r.status_code == 404


class TestPonziSignature:
    def test_clean_licensed_scheme_monitored(self, client):
        op = _operator(client)
        s = _scheme(client, "LegitFund", op=op["operator_id"], ret=8.0)
        for i in range(5):
            _flow(client, s["scheme_id"], f"inv-{i}", "deposit", 1_000_000)
        _flow(client, s["scheme_id"], "inv-0", "payout", 100_000)
        a = client.post(f"/v1/schemes/{s['scheme_id']}:assess",
                        headers=H()).json()
        assert a["verdict"] == "monitored"
        assert a["risk_score"] == 0
        assert a["investors"] == 5

    def test_ponzi_signature_detected(self, client):
        # Unlicensed + 40%/month promised + payouts eat 65% of deposits
        s = _scheme(client, "DoubblePay", ret=40.0)
        for i in range(10):
            _flow(client, s["scheme_id"], f"inv-{i}", "deposit", 1_000_000)
        for i in range(6):
            _flow(client, s["scheme_id"], f"inv-{i}", "payout", 1_100_000)
        a = client.post(f"/v1/schemes/{s['scheme_id']}:assess",
                        headers=H()).json()
        assert "unlicensed_operator" in a["signals"]
        assert "extreme_promised_return" in a["signals"]
        assert "payout_from_deposits" in a["signals"]
        assert a["risk_score"] >= 70
        assert a["verdict"] in ("critical", "frozen")

    def test_frozen_scheme_seals_books(self, client):
        s = _scheme(client, "MegaYield", ret=100.0)
        for i in range(10):
            _flow(client, s["scheme_id"], f"inv-{i}", "deposit", 1_000_000)
        for i in range(9):
            _flow(client, s["scheme_id"], f"inv-{i}", "payout", 1_050_000)
        a = client.post(f"/v1/schemes/{s['scheme_id']}:assess",
                        headers=H()).json()
        assert a["verdict"] == "frozen"  # 35+25+25 = 85 -> +? recheck
        # any new flow is refused — history under investigation is sealed
        r = _flow(client, s["scheme_id"], "inv-new", "deposit", 500)
        assert r.status_code == 409

    def test_assessments_persist_as_evidence(self, client, db):
        s = _scheme(client, "TrackMe", ret=50.0)
        client.post(f"/v1/schemes/{s['scheme_id']}:assess", headers=H())
        client.post(f"/v1/schemes/{s['scheme_id']}:assess", headers=H())
        rows = db.query(
            "SELECT verdict FROM iv_scheme_assessments WHERE scheme_id = :s",
            {"s": s["scheme_id"]})
        assert len(rows) == 2  # immutable history, one row per assessment


class TestPublicLookup:
    def test_lookup_verdicts(self, client):
        op = _operator(client)
        _scheme(client, "GoodFund", op=op["operator_id"], ret=5.0)
        _scheme(client, "ShadyFund", ret=80.0)
        good = client.post("/v1/schemes:lookup", headers=H(),
                           json={"name": "goodfund"}).json()
        assert good["verdict"] == "listed"
        unlicensed = client.post("/v1/schemes:lookup", headers=H(),
                                 json={"name": "ShadyFund"}).json()
        assert unlicensed["verdict"] == "unlicensed"
        missing = client.post("/v1/schemes:lookup", headers=H(),
                              json={"name": "NoSuchScheme"}).json()
        assert missing["verdict"] == "not_listed"

    def test_frozen_scheme_public_verdict(self, client):
        s = _scheme(client, "CollapseInc", ret=95.0)
        for i in range(10):
            _flow(client, s["scheme_id"], f"i{i}", "deposit", 1_000_000)
        for i in range(9):
            _flow(client, s["scheme_id"], f"i{i}", "payout", 1_000_000)
        client.post(f"/v1/schemes/{s['scheme_id']}:assess", headers=H())
        v = client.post("/v1/schemes:lookup", headers=H(),
                        json={"name": "CollapseInc"}).json()
        assert v["verdict"] == "do_not_invest"
