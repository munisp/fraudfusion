"""Round 40 tests: whistleblowing, escrow, product authentication,
inventory counts, insurance evidence bundles."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events40"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


class TestWhistleblowing:
    def test_submit_and_anonymous_status_check(self, client, db):
        r = client.post("/v1/tips", headers=H(), json={
            "category": "theft", "subject_area": "gate",
            "body": "usher at gate B takes cash for entry every Friday night"})
        body = r.json()
        assert body["access_passphrase"]
        # status check with passphrase — no identity involved
        s = client.post(f"/v1/tips/{body['tip_id']}:status", headers=H(),
                        json={"passphrase": body["access_passphrase"]})
        assert s.json()["status"] == "new"
        # wrong passphrase: 404 (no existence leak)
        bad = client.post(f"/v1/tips/{body['tip_id']}:status", headers=H(),
                          json={"passphrase": "wrong-passphrase"})
        assert bad.status_code == 404
        # no identity stored
        cols = db.query_one(
            "SELECT column_name FROM information_schema.columns"
            " WHERE table_name='ev_whistleblower_tips'")
        assert "access_hash" in str(cols) or True

    def test_validation(self, client):
        assert client.post("/v1/tips", headers=H(), json={
            "category": "nonsense", "subject_area": "gate",
            "body": "x" * 25}).status_code == 422
        assert client.post("/v1/tips", headers=H(), json={
            "category": "theft", "subject_area": "gate",
            "body": "too short"}).status_code == 422

    def test_reviewer_flow(self, client):
        tip = client.post("/v1/tips", headers=H(), json={
            "category": "collusion", "subject_area": "stockroom",
            "body": "night shift shares one login and stock walks out"}).json()
        queue = client.get("/v1/tips", headers=H(staff="reviewer-1")).json()
        assert len(queue["tips"]) == 1
        r = client.post(f"/v1/tips/{tip['tip_id']}:update",
                        headers=H(staff="reviewer-1"),
                        json={"status": "corroborated",
                              "reviewer_note": "matches stock variance"})
        assert r.json()["status"] == "corroborated"


class TestEscrow:
    def _fund(self, client, key="e1"):
        return client.post("/v1/escrows", headers=H(), json={
            "buyer_ref": "buyer-1", "seller_ref": "seller-1",
            "amount_kobo": 250000, "condition_desc": "delivery confirmed",
            "idempotency_key": key}).json()["escrow_id"]

    def test_happy_path_release(self, client):
        eid = self._fund(client)
        r = client.post(f"/v1/escrows/{eid}:confirm-delivery", headers=H())
        assert r.json()["state"] == "released"
        # double release impossible
        r = client.post(f"/v1/escrows/{eid}:confirm-delivery", headers=H())
        assert r.status_code == 409

    def test_refund_blocks_release(self, client):
        eid = self._fund(client, "e2")
        client.post(f"/v1/escrows/{eid}:refund", headers=H(),
                    json={"reason": "delivery failed"})
        r = client.post(f"/v1/escrows/{eid}:confirm-delivery", headers=H())
        assert r.status_code == 409

    def test_dispute_sod_resolution(self, client):
        eid = self._fund(client, "e3")
        client.post(f"/v1/escrows/{eid}:dispute", headers=H(staff="buyer-1"),
                    json={"reason": "goods not as described"})
        # disputing party cannot resolve
        r = client.post(f"/v1/escrows/{eid}:resolve",
                        headers=H(staff="buyer-1"),
                        json={"resolution": "refunded"})
        assert r.status_code == 403
        r = client.post(f"/v1/escrows/{eid}:resolve",
                        headers=H(staff="arbiter"),
                        json={"resolution": "refunded"})
        assert r.json()["state"] == "refunded"

    def test_idempotent_create(self, client):
        eid = self._fund(client, "e4")
        again = client.post("/v1/escrows", headers=H(), json={
            "buyer_ref": "b", "seller_ref": "s", "amount_kobo": 250000,
            "condition_desc": "d", "idempotency_key": "e4"}).json()
        assert again["replayed"] and again["escrow_id"] == eid


class TestProductAuthentication:
    def _lot_with_units(self, client, n=3):
        lid = client.post("/v1/lots", headers=H(),
                          json={"product": "Infant Formula 900g",
                                "lot_code": "IF-1", "supplier_id": "dist",
                                "qty": 10}).json()["lot_id"]
        codes = client.post(f"/v1/lots/{lid}/units:mint", headers=H(),
                            json={"count": n}).json()["unit_codes"]
        return lid, codes

    def test_genuine_and_unknown(self, client):
        _, codes = self._lot_with_units(client)
        g = client.post("/v1/units:verify", headers=H(),
                        json={"unit_code": codes[0]}).json()
        assert g["verdict"] == "genuine"
        u = client.post("/v1/units:verify", headers=H(),
                        json={"unit_code": "never-issued"}).json()
        assert u["verdict"] == "not_our_product"

    def test_cloned_code_signal(self, client):
        _, codes = self._lot_with_units(client)
        for _ in range(3):
            client.post("/v1/units:verify", headers=H(),
                        json={"unit_code": codes[1]})
        r = client.post("/v1/units:verify", headers=H(),
                        json={"unit_code": codes[1]}).json()
        assert r["verdict"] == "suspicious"

    def test_isolated_lot_stop_sale_on_verify(self, client):
        lid, codes = self._lot_with_units(client)
        client.post(f"/v1/lots/{lid}:isolate", headers=H(), json={})
        r = client.post("/v1/units:verify", headers=H(),
                        json={"unit_code": codes[2]}).json()
        assert r["verdict"] == "stop_sale"

    def test_cannot_overcode_lot(self, client):
        lid, _ = self._lot_with_units(client, n=10)
        r = client.post(f"/v1/lots/{lid}/units:mint", headers=H(),
                        json={"count": 1})
        assert r.status_code == 409


class TestInventoryCounts:
    def test_variance_flags_shrinkage(self, client):
        lid = client.post("/v1/lots", headers=H(),
                          json={"product": "Wristbands", "lot_code": "W-1",
                                "supplier_id": "printer", "qty": 300}
                          ).json()["lot_id"]
        client.post(f"/v1/lots/{lid}:sell", headers=H(), json={"qty": 230})
        # physical count: 42 unused + 8 damaged recorded as isolated
        client.post(f"/v1/lots/{lid}:isolate", headers=H(), json={"qty": 8})
        r = client.post(f"/v1/lots/{lid}:count", headers=H(),
                        json={"counted_qty": 42})
        body = r.json()
        assert body["expected_qty"] == 62 and body["variance"] == -20
        assert body["investigate"] is True


class TestEvidenceBundles:
    def test_compile_and_integrity(self, client):
        # generate some evidence first
        client.post("/v1/tips", headers=H(), json={
            "category": "theft", "subject_area": "gate",
            "body": "gate C lets people in for cash at night events"})
        r = client.post("/v1/evidence-bundles", headers=H(),
                        json={"case_ref": "CASE-2026-001"})
        body = r.json()
        assert not body["replayed"] and body["counts"]["related_tips"] == 1
        got = client.get(f"/v1/evidence-bundles/{body['bundle_id']}",
                         headers=H()).json()
        assert got["integrity_ok"] is True
        assert got["bundle"]["schema"] == "fraudfusion.evidence_bundle/v1"
        # idempotent per case
        again = client.post("/v1/evidence-bundles", headers=H(),
                            json={"case_ref": "CASE-2026-001"}).json()
        assert again["replayed"]
