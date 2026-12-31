"""Round 51 tests: six adjacent verticals (voting, transit, pharma, exams,
markets, warehouse) + gate-scanner geolocation and staff metadata."""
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
    return Database(database_url=clone_migrated("events51"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


class TestGateGeoMetadata:
    def _event_sold(self, client, **kw):
        ev = client.post("/v1/events", headers=H(), json={
            "name": "Geo Show", "venue": "Arena",
            "starts_at": "2027-06-01T18:00:00Z", "capacity": 50, **kw}).json()
        mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                           headers=H(), json={"count": 2,
                                              "unit_price_kobo": 500,
                                              "idempotency_key": "geo1"}
                           ).json()
        tid = mint["ticket_ids"][0]
        client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
            "owner_kyc_id": "k", "idempotency_key": "geo-sell"})
        return ev["event_id"], tid

    def test_scan_stores_geo_and_staff_metadata(self, client, db):
        ev_id, tid = self._event_sold(client)
        r = client.post(f"/v1/events/{ev_id}/gate:scan", headers=H(), json={
            "gate_id": "g1", "staff_name": "Adaeze Okafor",
            "staff_phone": "+2348012345678",
            "scans": [{"serial": tid, "client_scan_id": "geo-scan-1",
                       "latitude": 6.5244, "longitude": 3.3792,
                       "accuracy_m": 8.0}]})
        assert r.status_code == 200 and r.json()["admitted"] == 1
        row = db.query_one(
            "SELECT latitude, longitude, staff_name, staff_phone"
            " FROM ev_gate_scans WHERE client_scan_id = 'geo-scan-1'")
        assert abs(row["latitude"] - 6.5244) < 0.0001
        assert row["staff_name"] == "Adaeze Okafor"
        # Round 60 (W6): phone numbers are stored as keyed HMAC hashes —
        # never raw, never bare-sha256 (dictionary-attackable).
        from app.pii import pii_hash
        assert row["staff_phone"] == pii_hash("+2348012345678")
        assert row["staff_phone"] != "+2348012345678"

    def test_geofence_anomaly_raised(self, client):
        ev_id, tid = self._event_sold(client, venue_lat=6.5244,
                                      venue_lng=3.3792, geofence_m=500)
        r = client.post(f"/v1/events/{ev_id}/gate:scan", headers=H(), json={
            "gate_id": "g1", "scans": [
                {"serial": tid, "client_scan_id": "geo-scan-far",
                 "latitude": 9.0765, "longitude": 7.3986}]}).json()  # Abuja!
        assert any(a["type"] == "outside_geofence" for a in r["anomalies"])

    def test_inside_geofence_no_anomaly(self, client):
        ev_id, tid = self._event_sold(client, venue_lat=6.5244,
                                      venue_lng=3.3792, geofence_m=2000)
        r = client.post(f"/v1/events/{ev_id}/gate:scan", headers=H(), json={
            "gate_id": "g1", "scans": [
                {"serial": tid, "client_scan_id": "geo-scan-near",
                 "latitude": 6.5250, "longitude": 3.3798}]}).json()
        assert r["admitted"] == 1
        assert not any(a["type"] == "outside_geofence" for a in r["anomalies"])


class TestVoting:
    def test_full_flow_and_one_vote_rule(self, client):
        el = client.post("/v1/elections", headers=H(),
                         json={"name": "AGM 2027"}).json()
        d = client.post(f"/v1/elections/{el['election_id']}/delegates",
                        headers=H(), json={"delegate_ref": "D001",
                                           "full_name": "Bola Ahmed",
                                           "phone": "08012345678"}).json()
        assert d["credential_code"].startswith("FF1.")
        b = client.post(f"/v1/elections/{el['election_id']}/ballots",
                        headers=H(), json={
                            "credential_code": d["credential_code"],
                            "choice": "candidate-a"})
        assert b.status_code == 200 and "receipt" in b.json()
        # repeat vote rejected
        b2 = client.post(f"/v1/elections/{el['election_id']}/ballots",
                         headers=H(), json={
                             "credential_code": d["credential_code"],
                             "choice": "candidate-b"})
        assert b2.status_code == 409
        t = client.get(f"/v1/elections/{el['election_id']}/tally",
                       headers=H()).json()
        assert t["ballots_cast"] == 1

    def test_revoked_credential_rejected(self, client):
        el = client.post("/v1/elections", headers=H(),
                         json={"name": "E2"}).json()
        d = client.post(f"/v1/elections/{el['election_id']}/delegates",
                        headers=H(), json={"delegate_ref": "D002",
                                           "full_name": "X",
                                           "phone": "0801"}).json()
        client.post(f"/v1/delegates/{d['delegate_id']}:revoke", headers=H())
        b = client.post(f"/v1/elections/{el['election_id']}/ballots",
                        headers=H(), json={
                            "credential_code": d["credential_code"],
                            "choice": "a"})
        assert b.status_code == 403


class TestTransit:
    def _trip(self, client, capacity=2):
        r = client.post("/v1/routes", headers=H(), json={
            "name": "Oshodi-Ikeja", "origin": "Oshodi",
            "destination": "Ikeja", "fare_kobo": 30000}).json()
        t = client.post("/v1/trips", headers=H(), json={
            "route_id": r["route_id"], "vehicle_plate": "LAG-123-XY",
            "departs_at": "2027-01-01T08:00:00Z",
            "capacity": capacity}).json()
        return t["trip_id"]

    def test_sell_board_capacity(self, client):
        trip = self._trip(client, capacity=2)
        a = client.post(f"/v1/trips/{trip}/tickets", headers=H(),
                        json={"idempotency_key": "t1"}).json()
        assert a["signed_code"].startswith("FF1.")
        client.post(f"/v1/trips/{trip}/tickets", headers=H(),
                    json={"idempotency_key": "t2"})
        full = client.post(f"/v1/trips/{trip}/tickets", headers=H(),
                           json={"idempotency_key": "t3"})
        assert full.status_code == 409  # capacity hard stop
        b = client.post(f"/v1/trips/{trip}:board", headers=H(),
                        json={"serial_human": a["serial_human"]})
        assert b.status_code == 200
        b2 = client.post(f"/v1/trips/{trip}:board", headers=H(),
                         json={"serial_human": a["serial_human"]})
        assert b2.status_code == 409  # already boarded
        m = client.get(f"/v1/trips/{trip}/manifest", headers=H()).json()
        assert m["boarded"] == 1 and m["revenue_kobo"] == 60000


class TestPharma:
    def test_register_lookup_recall(self, client):
        p = client.post("/v1/products", headers=H(), json={
            "name": "Amatem Forte", "regulator_no": "NAFDAC-A1-2345",
            "manufacturer": "Fidson"}).json()
        assert p["status"] == "active"
        dup = client.post("/v1/products", headers=H(), json={
            "name": "Amatem Forte", "regulator_no": "NAFDAC-A1-2345",
            "manufacturer": "Fidson"}).json()
        assert dup["replayed"] is True
        lk = client.get("/v1/products:lookup", headers=H(),
                        params={"regulator_no": "NAFDAC-A1-2345"}).json()
        assert lk["registered"] and lk["status"] == "active"
        rc = client.post(f"/v1/products/{p['product_id']}:recall",
                         headers=H()).json()
        assert rc["status"] == "recalled"
        lk2 = client.get("/v1/products:lookup", headers=H(),
                         params={"regulator_no": "NAFDAC-A1-2345"}).json()
        assert lk2["status"] == "recalled"


class TestExams:
    def test_admission_once_and_script_seal(self, client):
        ex = client.post("/v1/exams", headers=H(), json={
            "name": "WAEC Mock", "starts_at": "2027-03-01T09:00:00Z",
            "capacity": 2}).json()["exam_id"]
        c = client.post(f"/v1/exams/{ex}/candidates", headers=H(), json={
            "candidate_no": "C001", "full_name": "Chioma Eze",
            "phone": "0809"}).json()
        assert "cnd_" in c["candidate_id"]
        a = client.post(f"/v1/exams/{ex}:admit", headers=H(),
                        json={"candidate_no": "C001"})
        assert a.status_code == 200
        a2 = client.post(f"/v1/exams/{ex}:admit", headers=H(),
                         json={"candidate_no": "C001"})
        assert a2.status_code == 409  # no double admission
        s = client.post(f"/v1/exams/{ex}/scripts:seal", headers=H(), json={
            "batch_key": "hall-a", "script_ids": ["s1", "s2", "s3"]}).json()
        assert s["script_count"] == 3 and s["merkle_root"]
        # same key, different roster = tamper evidence
        t = client.post(f"/v1/exams/{ex}/scripts:seal", headers=H(), json={
            "batch_key": "hall-a", "script_ids": ["s1", "s2", "s4"]})
        assert t.status_code == 409


class TestMarkets:
    def test_signed_receipt_and_collections(self, client):
        m = client.post("/v1/markets", headers=H(), json={
            "name": "Balogun", "lga": "Lagos Island"}).json()
        c = client.post(f"/v1/markets/{m['market_id']}/collectors",
                        headers=H(), json={"full_name": "Kunle",
                                           "phone": "0803"}).json()
        r = client.post(f"/v1/markets/{m['market_id']}/receipts",
                        headers=H(), json={
                            "collector_id": c["collector_id"],
                            "payer_ref": "stall-42",
                            "amount_kobo": 50000}).json()
        assert r["signed_code"].startswith("FF1.")
        col = client.get(f"/v1/markets/{m['market_id']}/collections",
                         headers=H()).json()
        assert col["receipts"] == 1 and col["collected_kobo"] == 50000

    def test_inactive_collector_cannot_issue(self, client):
        m = client.post("/v1/markets", headers=H(), json={
            "name": "Onitsha Main", "lga": "Onitsha North"}).json()
        r = client.post(f"/v1/markets/{m['market_id']}/receipts",
                        headers=H(), json={
                            "collector_id": "col_ghost",
                            "payer_ref": "stall-1",
                            "amount_kobo": 1000})
        assert r.status_code == 404


class TestWarehouse:
    def _wh(self, client):
        return client.post("/v1/warehouses", headers=H(), json={
            "name": "Kano Grains", "location": "Kano",
            "capacity_bags": 100}).json()["warehouse_id"]

    def test_intake_seal_and_dual_control(self, client):
        w = self._wh(client)
        i = client.post(f"/v1/warehouses/{w}/intakes", headers=H(), json={
            "batch_key": "harvest-1", "commodity": "maize", "grade": "A",
            "bag_ids": ["bag1", "bag2", "bag3"]}).json()
        assert i["bags"] == 3 and i["merkle_root"]
        wd = client.post(f"/v1/warehouses/{w}/withdrawals", headers=H(),
                         json={"bags": 2, "reason": "sale"}).json()
        # requester cannot approve own withdrawal
        same = client.post(f"/v1/withdrawals/{wd['withdrawal_id']}:decide",
                           headers=H(), json={"approve": True})
        assert same.status_code == 403
        other = client.post(f"/v1/withdrawals/{wd['withdrawal_id']}:decide",
                            headers=H(staff="manager-2"),
                            json={"approve": True})
        assert other.status_code == 200
        st = client.get(f"/v1/warehouses/{w}/stock", headers=H()).json()
        assert st["bags_in_stock"] == 1

    def test_oversell_stock_rejected(self, client):
        w = self._wh(client)
        client.post(f"/v1/warehouses/{w}/intakes", headers=H(), json={
            "batch_key": "h1", "commodity": "rice",
            "bag_ids": ["b1"]})
        r = client.post(f"/v1/warehouses/{w}/withdrawals", headers=H(),
                        json={"bags": 5, "reason": "sale"})
        assert r.status_code == 409
