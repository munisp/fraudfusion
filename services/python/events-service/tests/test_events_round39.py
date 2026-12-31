"""Round 39 tests: atomic transfer, re-entry/VIP lanes, hospitality tabs,
courier collections, terminal registry, lot traceability, payee callbacks,
refund baseline alerting."""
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
    return Database(database_url=clone_migrated("events39"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def sold_ticket(client, db, tier="general"):
    eid = client.post("/v1/events", headers=H(),
                      json={"name": "E", "capacity": 10}).json()["event_id"]
    tid = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                      json={"count": 1, "unit_price_kobo": 100,
                            "idempotency_key": f"m-{tier}-"
                            f"{db.query_one('SELECT count(*) n FROM ev_ticket_assets')['n']}"}
                      ).json()["ticket_ids"][0]
    if tier != "general":
        db.execute("UPDATE ev_ticket_assets SET tier=:t WHERE id=:i",
                   {"t": tier, "i": tid})
    client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                json={"owner_kyc_id": "buyer-1",
                      "idempotency_key": f"s-{tid}"})
    serial = db.query_one("SELECT serial FROM ev_ticket_assets WHERE id=:i",
                          {"i": tid})["serial"]
    return eid, tid, serial


class TestAtomicTransfer:
    def test_transfer_retires_old_issues_new(self, client, db):
        eid, tid, old_serial = sold_ticket(client, db)
        r = client.post(f"/v1/tickets/{tid}:transfer", headers=H(),
                        json={"new_owner_kyc_id": "buyer-2",
                              "idempotency_key": "xfr-1"})
        body = r.json()
        assert not body["replayed"]
        old = db.query_one("SELECT state, replaced_by FROM ev_ticket_assets"
                           " WHERE id=:i", {"i": tid})
        assert old["state"] == "voided" and old["replaced_by"] == body["new_ticket_id"]
        # old serial is dead at the gate
        g = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "g1",
                              "scans": [{"serial": old_serial,
                                         "client_scan_id": "cs-old"}]})
        assert g.json()["admitted"] == 0
        assert g.json()["anomalies"][0]["type"] == "scan_on_voided"

    def test_transfer_idempotent(self, client, db):
        _, tid, _ = sold_ticket(client, db)
        a = client.post(f"/v1/tickets/{tid}:transfer", headers=H(),
                        json={"new_owner_kyc_id": "b2",
                              "idempotency_key": "x1"}).json()
        b = client.post(f"/v1/tickets/{tid}:transfer", headers=H(),
                        json={"new_owner_kyc_id": "b2",
                              "idempotency_key": "x1"}).json()
        assert b["replayed"] and b["new_ticket_id"] == a["new_ticket_id"]

    def test_scanned_ticket_cannot_transfer(self, client, db):
        eid, tid, serial = sold_ticket(client, db)
        client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                    json={"gate_id": "g1", "scans": [
                        {"serial": serial, "client_scan_id": "cs-1"}]})
        r = client.post(f"/v1/tickets/{tid}:transfer", headers=H(),
                        json={"new_owner_kyc_id": "b2",
                              "idempotency_key": "x2"})
        assert r.status_code == 409


class TestLanesAndReentry:
    def test_vip_lane_rejects_general_ticket(self, client, db):
        eid, tid, serial = sold_ticket(client, db)
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "vip-gate",
                              "scans": [{"serial": serial,
                                         "client_scan_id": "cs-v",
                                         "lane": "vip"}]})
        body = r.json()
        assert body["admitted"] == 0
        assert body["anomalies"][0]["type"] == "vip_lane_without_tier"

    def test_vip_lane_accepts_vip_ticket(self, client, db):
        eid, tid, serial = sold_ticket(client, db, tier="vip")
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "vip-gate",
                              "scans": [{"serial": serial,
                                         "client_scan_id": "cs-v",
                                         "lane": "vip"}]})
        assert r.json()["admitted"] == 1

    def test_reentry_valid_after_admission(self, client, db):
        eid, tid, serial = sold_ticket(client, db)
        client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                    json={"gate_id": "g1", "scans": [
                        {"serial": serial, "client_scan_id": "cs-1"}]})
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "g1", "scans": [
                            {"serial": serial, "client_scan_id": "cs-2",
                             "scan_type": "reentry"}]})
        assert r.json()["anomaly_count"] == 0
        state = db.query_one("SELECT state FROM ev_ticket_assets WHERE id=:i",
                             {"i": tid})["state"]
        assert state == "scanned"

    def test_reentry_without_admission_flagged(self, client, db):
        eid, tid, serial = sold_ticket(client, db)
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "g1", "scans": [
                            {"serial": serial, "client_scan_id": "cs-1",
                             "scan_type": "reentry"}]})
        assert r.json()["anomalies"][0]["type"] == "invalid_reentry"


class TestHospitalityTabs:
    def test_unverified_deposit_zero_limit(self, client):
        r = client.post("/v1/tabs", headers=H(),
                        json={"booking_ref": "BK-1", "deposit_kobo": 500000,
                              "deposit_verified": False})
        assert r.json()["tab_limit_kobo"] == 0
        tab = r.json()["tab_id"]
        c = client.post(f"/v1/tabs/{tab}/charges", headers=H(),
                        json={"outlet": "bar", "amount_kobo": 100})
        assert c.status_code == 409

    def test_verified_deposit_sets_limit_shared_across_outlets(self, client):
        tab = client.post("/v1/tabs", headers=H(),
                          json={"booking_ref": "BK-2", "deposit_kobo": 1000,
                                "deposit_verified": True}).json()["tab_id"]
        assert client.post(f"/v1/tabs/{tab}/charges", headers=H(),
                           json={"outlet": "bar", "amount_kobo": 700}
                           ).status_code == 200
        r = client.post(f"/v1/tabs/{tab}/charges", headers=H(),
                        json={"outlet": "minibar", "amount_kobo": 400})
        assert r.status_code == 409  # 700+400 > 1000 shared limit

    def test_verify_deposit_lifts_limit(self, client):
        tab = client.post("/v1/tabs", headers=H(),
                          json={"booking_ref": "BK-3", "deposit_kobo": 2000,
                                "deposit_verified": False}).json()["tab_id"]
        client.post(f"/v1/tabs/{tab}:verify-deposit", headers=H())
        assert client.post(f"/v1/tabs/{tab}/charges", headers=H(),
                           json={"outlet": "kitchen", "amount_kobo": 1500}
                           ).status_code == 200


class TestCollections:
    def test_single_use(self, client):
        cid = client.post("/v1/collections", headers=H(),
                          json={"order_ref": "O-1", "order_paid": True,
                                "collector_name": "Rider A",
                                "items": "2 bottles"}).json()["collection_id"]
        assert client.post(f"/v1/collections/{cid}:use",
                           headers=H()).json()["released"]
        r = client.post(f"/v1/collections/{cid}:use", headers=H())
        assert r.status_code == 409

    def test_unpaid_order_never_releases(self, client):
        cid = client.post("/v1/collections", headers=H(),
                          json={"order_ref": "O-2", "order_paid": False,
                                "collector_name": "Rider B",
                                "items": "1 case"}).json()["collection_id"]
        r = client.post(f"/v1/collections/{cid}:use", headers=H())
        assert r.status_code == 409 and "not confirmed" in r.text


class TestTerminalRegistry:
    def test_lookalike_terminal_detected(self, client):
        client.post("/v1/terminals", headers=H(),
                    json={"serial": "PAX-123",
                          "settlement_account": "official-acct"})
        bad = client.post("/v1/terminals:verify", headers=H(),
                          json={"serial": "PAX-999",
                                "settlement_account": "official-acct"}).json()
        assert not bad["registered"] and not bad["official"]
        mism = client.post("/v1/terminals:verify", headers=H(),
                           json={"serial": "PAX-123",
                                 "settlement_account": "rogue-acct"}).json()
        assert mism["registered"] and not mism["official"]


class TestLotTraceability:
    def test_full_lifecycle_and_trace(self, client):
        lid = client.post("/v1/lots", headers=H(),
                          json={"product": "Whisky 75cl", "lot_code": "L-9",
                                "supplier_id": "dist-1",
                                "qty": 100}).json()["lot_id"]
        client.post(f"/v1/lots/{lid}:sell", headers=H(), json={"qty": 40})
        trace = client.get(f"/v1/lots/{lid}/trace", headers=H()).json()
        assert trace["qty_sold"] == 40 and trace["qty_unexplained"] == 60

    def test_isolated_lot_stop_sale(self, client):
        lid = client.post("/v1/lots", headers=H(),
                          json={"product": "Formula 900g", "lot_code": "F-1",
                                "supplier_id": "dist-2", "qty": 50}
                          ).json()["lot_id"]
        client.post(f"/v1/lots/{lid}:isolate", headers=H(), json={})
        r = client.post(f"/v1/lots/{lid}:sell", headers=H(), json={"qty": 1})
        assert r.status_code == 409 and "STOP SALE" in r.text

    def test_oversell_blocked(self, client):
        lid = client.post("/v1/lots", headers=H(),
                          json={"product": "Beer", "lot_code": "B-1",
                                "supplier_id": "d", "qty": 10}
                          ).json()["lot_id"]
        assert client.post(f"/v1/lots/{lid}:sell", headers=H(),
                           json={"qty": 11}).status_code == 409


class TestPayeeCallbacks:
    def _held_payable(self, client):
        from datetime import datetime, timezone
        r = client.post("/v1/payables", headers=H(), json={
            "vendor_id": "v1", "vendor_kyb_status": "verified",
            "invoice_ref": "INV-CB", "amount_kobo": 5000,
            "payee_account": "acct", "idempotency_key": "pk-cb",
            "payee_changed_at": datetime.now(timezone.utc).isoformat()})
        pid = r.json()["payable_id"]
        r = client.post(f"/v1/payables/{pid}:approve", headers=H(staff="ap"))
        assert r.json()["state"] == "on_hold"
        return pid

    def test_hold_requires_callback(self, client):
        pid = self._held_payable(client)
        r = client.post(f"/v1/payables/{pid}:approve", headers=H(staff="ap"))
        assert r.status_code == 409 and "callback" in r.text

    def test_callback_lifts_hold(self, client):
        pid = self._held_payable(client)
        client.post(f"/v1/payables/{pid}:callback", headers=H(),
                    json={"verifier": "finance-2", "contact_source": "on_file",
                          "beneficiary_match": True, "decision": "legit"})
        r = client.post(f"/v1/payables/{pid}:approve", headers=H(staff="ap"))
        assert r.json()["state"] == "approved"

    def test_callback_source_must_be_on_file(self, client):
        pid = self._held_payable(client)
        r = client.post(f"/v1/payables/{pid}:callback", headers=H(),
                        json={"verifier": "f", "contact_source": "new_email",
                              "beneficiary_match": True, "decision": "x"})
        assert r.status_code == 422


class TestRefundBaseline:
    def test_spike_alert(self, client, db):
        eid, tid, _ = sold_ticket(client, db)
        rid = client.post(f"/v1/tickets/{tid}:refund", headers=H(),
                          json={}).json()["refund_id"]
        client.post(f"/v1/refunds/{rid}:decide", headers=H(staff="mgr"),
                    json={"approve": True})
        r = client.get(f"/v1/events/{eid}/reconciliation", headers=H())
        body = r.json()
        assert body["refunds_today"]["count"] == 1
        assert body["refund_baseline_alert"] is True  # no peer events
