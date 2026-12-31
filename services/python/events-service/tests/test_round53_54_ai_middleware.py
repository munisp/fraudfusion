"""Rounds 53-54 tests: workflow activities, CV screen-recapture guard,
behavioral anomaly scoring, collusion rings, collapse forecasting,
LLM tip triage (fail-closed), APISIX route coverage."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402
from app import cv_guard, behavioral, forecast, triage  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events5354"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _png(kind: str) -> bytes:
    """Synthetic frames: 'print' = clean QR-like blocks; 'screen' = same
    blocks plus a simulated LCD moiré grid and a glare patch."""
    import numpy as np
    from PIL import Image
    rng = np.random.default_rng(7)
    blocks = (rng.random((32, 32)) > 0.5).astype(np.float64)
    a = np.repeat(np.repeat(blocks, 8, axis=0), 8, axis=1)
    if kind == "screen":
        yy, xx = np.mgrid[0:256, 0:256]
        a = 0.5 * a + 0.5 * (0.5 + 0.5 * np.sin(xx * np.pi / 2)
                             * np.sin(yy * np.pi / 2))
        a[200:256, 200:256] = 1.0  # glare
    img = Image.fromarray((a * 255).astype("uint8"), mode="L")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestCVGuard:
    def test_screen_frame_flagged(self):
        r = cv_guard.analyze_frame(_png("screen"))
        assert r["verdict"] == "screen_suspected"
        assert r["screen_probability"] > 0.5

    def test_clean_frame_passes(self):
        r = cv_guard.analyze_frame(_png("print"))
        assert r["verdict"] == "physical_print"

    def test_verify_frame_route(self, client, db):
        r = client.post("/v1/tickets/tkt_x:verify-frame", headers=H(),
                        content=_png("screen"),
                        params={},
                        )
        assert r.status_code == 200
        types = [row["event_type"] for row in db.query(
            "SELECT event_type FROM ff_outbox")]
        assert "gate.anomaly.screen_recapture" in types


class TestBehavioral:
    def test_outlier_gate_flagged(self, db):
        db.execute(
            "INSERT INTO ev_events (id, tenant_id, name, capacity)"
            " VALUES ('e1', 'acme', 'Show', 10000)")
        for i in range(4):
            for j in range(10):
                db.execute(
                    "INSERT INTO ev_gate_scans (id, tenant_id, event_id,"
                    " gate_id, staff_id, scanned_at, client_scan_id)"
                    " VALUES (:id, 'acme', 'e1', :g, 's', now(), :c)",
                    {"id": f"s{i}-{j}", "g": f"gate-{i}", "c": f"c{i}-{j}"})
        for j in range(90):
            db.execute(
                "INSERT INTO ev_gate_scans (id, tenant_id, event_id,"
                " gate_id, staff_id, scanned_at, client_scan_id)"
                " VALUES (:id, 'acme', 'e1', 'gate-x', 's', now(), :c)",
                {"id": f"sx{j}", "c": f"cx{j}"})
        r = behavioral.gate_scan_anomalies(db, tenant_id="acme",
                                           event_id="e1")
        assert [f["gate_id"] for f in r["flagged"]] == ["gate-x"]


class TestRings:
    def test_cross_vertical_ring_detected(self, client, db):
        # One account claimed by a payroll employment, an aid beneficiary
        # wallet and a vendor payable — the cross-vertical ring.
        db.execute(
            "INSERT INTO iv_payroll_persons (id, tenant_id, person_ref,"
            " identity_hash, full_name) VALUES ('p1', 'acme', 'PR1',"
            " 'ih1', 'Person One')")
        db.execute(
            "INSERT INTO iv_payroll_employments (id, tenant_id, person_id,"
            " agency, role, salary_account_hash, monthly_kobo) VALUES"
            " ('e1', 'acme', 'p1', 'agency', 'role', 'shared-acct-1', 1000)")
        db.execute(
            "INSERT INTO iv_beneficiaries (id, tenant_id, identity_hash,"
            " full_name, program, wallet_ref) VALUES ('b1', 'acme',"
            " 'bh1', 'Person One', 'grant', 'shared-acct-1')")
        db.execute(
            "INSERT INTO ev_vendor_payables (id, tenant_id, vendor_id,"
            " vendor_kyb_status, invoice_ref, amount_kobo, payee_account,"
            " submitted_by, idempotency_key) VALUES ('v1', 'acme', 'ven1',"
            " 'verified', 'inv-1', 1000, 'shared-acct-1', 'staff-1', 'ik1')")
        r = client.post("/v1/analytics/rings:detect", headers=H()).json()
        assert r["ring_count"] == 1
        members = r["rings"][0]
        tables = {m.split(":")[0] for m in members}
        assert tables >= {"iv_payroll_employments", "iv_beneficiaries",
                          "ev_vendor_payables"}


class TestForecast:
    def test_collapse_probability_high_on_declining_scheme(self, client, db):
        db.execute(
            "INSERT INTO iv_schemes (id, tenant_id, name) VALUES"
            " ('sch1', 'acme', 'SureWin')")
        amounts = [100, 90, 70, 40, 15]  # deposits drying up
        for i, a in enumerate(amounts):
            db.execute(
                "INSERT INTO iv_scheme_flows (id, tenant_id, scheme_id,"
                " investor_ref_hash, kind, amount_kobo)"
                " VALUES (:id, 'acme', 'sch1', 'h', 'deposit', :a)",
                {"id": f"d{i}", "a": a})
        db.execute(
            "INSERT INTO iv_scheme_flows (id, tenant_id, scheme_id,"
            " investor_ref_hash, kind, amount_kobo) VALUES"
            " ('p0', 'acme', 'sch1', 'h', 'payout', 250)")
        r = forecast.collapse_probability(db, tenant_id="acme",
                                          scheme_id="sch1")
        assert r["collapse_probability_30d"] > 0.5
        assert r["payout_coverage"] > 0.6

    def test_no_flows_honest_null(self, db):
        db.execute(
            "INSERT INTO iv_schemes (id, tenant_id, name) VALUES"
            " ('sch2', 'acme', 'Empty')")
        r = forecast.collapse_probability(db, tenant_id="acme",
                                          scheme_id="sch2")
        assert r["collapse_probability_30d"] is None


class TestTriage:
    def test_triage_with_stub_llm(self, client, db):
        tip = client.post("/v1/tips", headers=H(), json={
            "category": "diversion", "subject_area": "finance",
            "body": "Dem dey pay 50 ghost workers for Water Corporation,"
                    " like 4 million naira every month for Enugu"}).json()
        assert "tip_id" in tip, tip
        canned = ('{"amounts_ngn": [4000000],'
                  ' "organizations": ["Water Corporation"],'
                  ' "locations": ["Enugu"], "scheme_type": "payroll",'
                  ' "urgency": 4,'
                  ' "summary_en": "ghost payroll at water corp"}')

        class StubLLM:
            def complete(self, prompt):
                return canned
        r = triage.triage_tip(db, tenant_id="acme",
                              tip_id=tip["tip_id"], llm=StubLLM())
        assert r["scheme_type"] == "payroll" and r["urgency"] == 4
        # names/orgs hashed, never raw
        assert all(len(h) == 64 for h in r["organization_hashes"])
        assert "Water Corporation" not in json.dumps(r["organization_hashes"])

    def test_route_fail_closed_without_model(self, client):
        tip = client.post("/v1/tips", headers=H(), json={
            "category": "other", "subject_area": "other", "body": "a test tip with enough characters to pass validation"}).json()
        r = client.post(f"/v1/tips/{tip['tip_id']}:triage", headers=H())
        assert r.status_code == 503


class TestWorkflows:
    def test_stale_withdrawal_escalates(self, client, db):
        w = client.post("/v1/warehouses", headers=H(), json={
            "name": "W", "location": "L", "capacity_bags": 10}).json()
        client.post(f"/v1/warehouses/{w['warehouse_id']}/intakes",
                    headers=H(), json={"batch_key": "i1", "commodity": "rice",
                                       "bag_ids": ["b1", "b2"]})
        wd = client.post(f"/v1/warehouses/{w['warehouse_id']}/withdrawals",
                         headers=H(), json={"bags": 1,
                                            "reason": "sale"}).json()
        db.execute("UPDATE wh_withdrawals SET created_at = now() - interval"
                   " '2 days' WHERE id = :id", {"id": wd["withdrawal_id"]})
        r = client.post("/v1/workflows:run", headers=H(), json={
            "activity": "escalate_stale_withdrawals"}).json()
        assert r["stale_withdrawals"] == 1
        types = [row["event_type"] for row in db.query(
            "SELECT event_type FROM ff_outbox")]
        assert "workflow.withdrawal_stale" in types

    def test_unknown_activity_422(self, client):
        r = client.post("/v1/workflows:run", headers=H(),
                        json={"activity": "nope"})
        assert r.status_code == 422

    def test_privileged_routes_reject_non_manager(self, client):
        no_role = {"X-Internal-Token": TOKEN, "X-Tenant-ID": "acme",
                   "X-Staff-Id": "intern-1", "X-Staff-Role": "viewer"}
        r = client.post("/v1/workflows:run", headers=no_role,
                        json={"activity": "scheme_freeze_review"})
        assert r.status_code == 403
        r2 = client.post("/v1/analytics:publish", headers=no_role)
        assert r2.status_code == 403


class TestGatewayCoverage:
    def test_events_routes_in_gateway_config(self):
        import yaml
        cfg = yaml.safe_load(open(
            Path(__file__).resolve().parents[4]
            / "deploy" / "gateway" / "apisix-routes.yaml"))
        ids = [r["id"] for r in cfg["routes"]]
        assert "events-gate-scan" in ids
        assert "events-codes-verify" in ids
        assert "events-admin" in ids
        for r in cfg["routes"]:
            if r.get("public") and r["id"].startswith("events-"):
                keys = set(r.get("plugins", {}))
                assert keys & {"key-auth", "openid-connect"}
                assert keys & {"limit-req", "limit-count"}
