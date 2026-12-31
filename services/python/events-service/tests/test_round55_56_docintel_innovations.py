"""Rounds 55-56 tests: middleware consistency (gateway coverage of all
public services, doc-verification deployability) + five detection
innovations (tip dedup, refund abuse, seasonal levy, impossible travel,
transit leakage)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402

TOKEN = "test-internal-token"
REPO = Path(__file__).resolve().parents[4]


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events5556"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


class TestMiddlewareConsistency:
    def test_all_public_services_gateway_routed(self):
        cfg = yaml.safe_load((REPO / "deploy" / "gateway"
                              / "apisix-routes.yaml").read_text())
        upstreams = {r["upstream_url"].split("//")[1].split(".")[0]
                     for r in cfg["routes"]}
        for svc in ("events-service", "kyc-api", "billing-service",
                    "intel-service", "doc-verification",
                    "onboarding-service"):
            assert svc in upstreams, f"{svc} not routed through APISIX"

    def test_doc_verification_deployable(self):
        assert (REPO / "services" / "python" / "doc-verification"
                / "Dockerfile").exists()
        k8s = (REPO / "deploy" / "kubernetes"
               / "doc-verification.yaml").read_text()
        assert "containerPort: 8092" in k8s

    def test_doc_intel_layers_present(self):
        d = REPO / "services" / "python" / "doc-verification"
        for mod in ("adapters.py", "deepfake.py", "liveness.py",
                    "forensics.py", "pipeline.py"):
            assert (d / mod).exists()
        adapters = (d / "adapters.py").read_text()
        for cap in ("PaddleOCRAdapter", "VLMAdapter", "DoclingAdapter"):
            assert cap in adapters


class TestTipDedup:
    def test_near_duplicate_cluster(self, client):
        body1 = ("The bursar diverts hostel fees to a private account"
                 " every single semester without fail")
        body2 = ("The bursar diverts hostel fees to a private account"
                 " every single semester without fail at all")
        for b in (body1, body2):
            client.post("/v1/tips", headers=H(), json={
                "category": "diversion", "subject_area": "finance",
                "body": b})
        r = client.post("/v1/tips:dedup-scan", headers=H()).json()
        assert r["cluster_count"] == 1
        assert len(r["clusters"][0]) == 2

    def test_distinct_tips_no_cluster(self, client):
        client.post("/v1/tips", headers=H(), json={
            "category": "theft", "subject_area": "stockroom",
            "body": "Warehouse stock disappears on Friday nights"})
        client.post("/v1/tips", headers=H(), json={
            "category": "collusion", "subject_area": "supplier",
            "body": "Contract awards rotate between three shell vendors"})
        r = client.post("/v1/tips:dedup-scan", headers=H()).json()
        assert r["cluster_count"] == 0


class TestRefundAbuse:
    def test_serial_refunder_flagged(self, client, db):
        db.execute(
            "INSERT INTO ev_events (id, tenant_id, name, capacity)"
            " VALUES ('ev1', 'acme', 'Show', 1000)")
        states = ["refunded", "refunded", "refund_held", "sold"]
        for i, st in enumerate(states):
            db.execute(
                "INSERT INTO ev_ticket_assets (id, tenant_id, event_id,"
                " serial, state, owner_kyc_id, unit_price_kobo) VALUES"
                f" ('t{i}', 'acme', 'ev1', 'ser{i}', '{st}', 'buyer-x', 100)")
        r = client.get("/v1/analytics/refund-abuse", headers=H()).json()
        assert len(r["flagged"]) == 1
        assert r["flagged"][0]["owner_kyc_id"] == "buyer-x"


class TestSeasonalLevy:
    def test_shortfall_detected(self, client, db):
        m = client.post("/v1/markets", headers=H(), json={
            "name": "M", "lga": "L"}).json()["market_id"]
        c = client.post(f"/v1/markets/{m}/collectors", headers=H(), json={
            "full_name": "C", "phone": "0801"}).json()["collector_id"]
        # three healthy Mondays, then a shortfall Monday
        for i, amt in enumerate([100000, 110000, 95000]):
            db.execute(
                "INSERT INTO mk_levy_receipts (id, tenant_id, market_id,"
                " collector_id, payer_ref, amount_kobo, signed_code,"
                " created_at) VALUES (:id, 'acme', :m, :c, 'p', :a, 'sig',"
                f" date '2026-12-{7 + i * 7}')",
                {"id": f"r{i}", "m": m, "c": c, "a": amt})
        db.execute(
            "INSERT INTO mk_levy_receipts (id, tenant_id, market_id,"
            " collector_id, payer_ref, amount_kobo, signed_code, created_at)"
            " VALUES ('r9', 'acme', :m, :c, 'p', 5000, 'sig',"
            " date '2026-12-28')",
            {"m": m, "c": c})
        r = client.get(f"/v1/analytics/markets/{m}/seasonal",
                       headers=H()).json()
        assert r["shortfall_alert"] is True
        assert r["z"] < -2.5


class TestImpossibleTravel:
    def test_shared_credential_flagged(self, client, db):
        db.execute(
            "INSERT INTO ev_events (id, tenant_id, name, capacity)"
            " VALUES ('ev1', 'acme', 'Show', 1000)")
        db.execute(
            "INSERT INTO ev_gate_scans (id, tenant_id, event_id, gate_id,"
            " staff_id, scanned_at, client_scan_id, latitude, longitude)"
            " VALUES ('s1', 'acme', 'ev1', 'g1', 'staff-x',"
            " '2027-01-01T10:00:00+00', 'c1', 6.5244, 3.3792)")   # Lagos
        db.execute(
            "INSERT INTO ev_gate_scans (id, tenant_id, event_id, gate_id,"
            " staff_id, scanned_at, client_scan_id, latitude, longitude)"
            " VALUES ('s2', 'acme', 'ev1', 'g2', 'staff-x',"
            " '2027-01-01T10:10:00+00', 'c2', 9.0765, 7.3986)")   # Abuja, 10min
        r = client.get("/v1/analytics/gates/ev1/impossible-travel",
                       headers=H()).json()
        assert len(r["flagged"]) == 1
        assert r["flagged"][0]["staff_id"] == "staff-x"
        types = [row["event_type"] for row in db.query(
            "SELECT event_type FROM ff_outbox")]
        assert "gate.impossible_travel" in types


class TestTransitLeakage:
    def test_boarded_without_revenue_flagged(self, client, db):
        rt = client.post("/v1/routes", headers=H(), json={
            "name": "A-B", "origin": "A", "destination": "B",
            "fare_kobo": 1000}).json()["route_id"]
        tp = client.post("/v1/trips", headers=H(), json={
            "route_id": rt, "vehicle_plate": "X",
            "departs_at": "2027-01-01T08:00:00Z", "capacity": 4}
        ).json()["trip_id"]
        t = client.post(f"/v1/trips/{tp}/tickets", headers=H(),
                        json={"idempotency_key": "lk1"}).json()
        client.post(f"/v1/trips/{tp}:board", headers=H(),
                    json={"serial_human": t["serial_human"]})
        # void the fare AFTER boarding: boarded passenger, zero revenue
        db.execute("UPDATE tr_trip_tickets SET state = 'boarded',"
                   " fare_kobo = 0 WHERE trip_id = :t", {"t": tp})
        db.execute("DELETE FROM tr_trip_tickets WHERE trip_id = :t",
                   {"t": tp})
        db.execute(
            "INSERT INTO tr_trip_tickets (id, tenant_id, trip_id,"
            " serial_human, fare_kobo, state) VALUES ('ghost', 'acme',"
            " :t, 'FF-AAAA-AAAA-AAAA-00', 0, 'boarded')", {"t": tp})
        r = client.get("/v1/analytics/transit/leakage", headers=H()).json()
        assert r["leakage_flags"] == 1
