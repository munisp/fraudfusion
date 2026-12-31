"""Round 48 tests: ticket fortification — rolling live codes, signed gate
manifests, transfer locks, anti-scalping, print-run provenance."""
from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402
from app import fortify  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events48"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _sold(client, starts="2027-06-01T18:00:00Z", batch="f1", buyer="kyc-b1"):
    ev = client.post("/v1/events", headers=H(), json={
        "name": "Show", "venue": "Arena", "starts_at": starts,
        "capacity": 100}).json()
    mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                       headers=H(), json={"count": 5, "unit_price_kobo": 500,
                                          "idempotency_key": batch}).json()
    tid = mint["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
        "owner_kyc_id": buyer, "idempotency_key": f"sell-{batch}"})
    return ev["event_id"], tid, mint


class TestRollingLiveCodes:
    def test_live_code_verifies_fresh(self, client):
        _, tid, _ = _sold(client)
        lc = client.post(f"/v1/tickets/{tid}:live-code", headers=H()).json()
        assert lc["live_code"].startswith("FF2.")
        assert 0 < lc["valid_seconds"] <= 120
        v = client.post("/v1/codes:verify-live", headers=H(),
                        json={"code": lc["live_code"]}).json()
        assert v["signature"] == "valid" and v["verdict"] == "admit"

    def test_stale_screenshot_rejected(self, client):
        _, tid, _ = _sold(client)
        lc = client.post(f"/v1/tickets/{tid}:live-code", headers=H()).json()
        stale_window = int(time.time()) // fortify.LIVE_WINDOW_SECONDS - 1
        db_code = lc["live_code"]
        # verify as if scanned two minutes later
        from app.db import get_db
        v = fortify.verify_live_code(get_db(), tenant_id="acme",
                                     code=db_code, at_window=stale_window)
        assert v["verdict"] == "reject" and "expired" in v["detail"]

    def test_live_code_requires_sold(self, client):
        ev = client.post("/v1/events", headers=H(), json={
            "name": "S", "capacity": 10}).json()
        mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                           headers=H(), json={"count": 1,
                                              "unit_price_kobo": 1,
                                              "idempotency_key": "m-un"}).json()
        r = client.post(
            f"/v1/tickets/{mint['ticket_ids'][0]}:live-code", headers=H())
        assert r.status_code == 409  # issued but unsold


class TestGateManifest:
    def test_manifest_signed_and_accurate(self, client):
        eid, tid, _ = _sold(client)
        client.post(f"/v1/tickets/{tid}:void", headers=H(),
                    json={"reason": "fraud"})
        m = client.get(f"/v1/events/{eid}/manifest", headers=H()).json()
        assert m["manifest"].startswith("FFM.")
        assert m["blocked_count"] == 1
        # verify the manifest signature offline-style
        import base64, json
        _, body, sig = m["manifest"].split(".")
        payload = json.loads(base64.urlsafe_b64decode(body + "=="))
        assert tid in payload["blocked"]
        pub = client.get("/v1/keys/public", headers=H()).json()
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        raw = base64.urlsafe_b64decode(pub["keys"][0]["public_key"] + "==")
        Ed25519PublicKey.from_public_bytes(raw).verify(
            base64.urlsafe_b64decode(sig + "=="), body.encode())  # no raise


class TestTransferLock:
    def test_locked_window_refuses_transfer(self, client, db):
        from datetime import datetime, timezone, timedelta
        soon = (datetime.now(timezone.utc) + timedelta(hours=2)
                ).isoformat().replace("+00:00", "Z")
        eid, tid, _ = _sold(client, starts=soon)
        client.post(f"/v1/events/{eid}:controls", headers=H(),
                    json={"transfer_lock_hours": 24})  # starts within lock
        r = client.post(f"/v1/tickets/{tid}:transfer", headers=H(), json={
            "new_owner_kyc_id": "kyc-b2", "idempotency_key": "tr-1"})
        assert r.status_code == 409
        assert "transfers locked" in r.json()["detail"]

    def test_outside_window_transfers(self, client):
        eid, tid, _ = _sold(client)
        client.post(f"/v1/events/{eid}:controls", headers=H(),
                    json={"transfer_lock_hours": 1})
        r = client.post(f"/v1/tickets/{tid}:transfer", headers=H(), json={
            "new_owner_kyc_id": "kyc-b2", "idempotency_key": "tr-2"})
        assert r.status_code == 200


class TestAntiScalping:
    def test_per_buyer_limit(self, client):
        eid, tid, mint = _sold(client, batch="lim1")
        client.post(f"/v1/events/{eid}:controls", headers=H(),
                    json={"per_buyer_limit": 1})
        r = client.post(f"/v1/tickets/{mint['ticket_ids'][1]}:sell",
                        headers=H(), json={"owner_kyc_id": "kyc-b1",
                                           "idempotency_key": "sell-lim2"})
        assert r.status_code == 409
        assert "purchase limit" in r.json()["detail"]
        # a different buyer is unaffected
        ok = client.post(f"/v1/tickets/{mint['ticket_ids'][1]}:sell",
                         headers=H(), json={"owner_kyc_id": "kyc-b9",
                                            "idempotency_key": "sell-lim3"})
        assert ok.status_code == 200

    def test_velocity_spike_alert(self, client, db):
        ev = client.post("/v1/events", headers=H(), json={
            "name": "Hot Show", "capacity": 1000}).json()
        mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                           headers=H(), json={"count": 25,
                                              "unit_price_kobo": 1,
                                              "idempotency_key": "vel1"}).json()
        for i, tid in enumerate(mint["ticket_ids"]):
            client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
                "owner_kyc_id": f"kyc-v{i}", "idempotency_key": f"sv-{i}"})
        row = db.query_one(
            "SELECT kind FROM iv_network_alerts"
            " WHERE tenant_id = 'acme' AND kind = 'sale_velocity_spike'")
        assert row is not None


class TestPrintProvenance:
    def test_mint_seals_merkle_root(self, client):
        _, _, mint = _sold(client, batch="prov1")
        assert mint["merkle_root"]
        p = client.get("/v1/batches/prov1/provenance", headers=H()).json()
        assert p["ticket_count"] == 5
        assert p["provenance_complete"] is True

    def test_merkle_root_matches_independent_recompute(self, client, db):
        _, _, mint = _sold(client, batch="prov2")
        import hashlib
        ids = sorted(mint["ticket_ids"])
        leaves = [hashlib.sha256(i.encode()).digest() for i in ids]
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        while len(leaves) > 1:
            if len(leaves) % 2:
                leaves.append(leaves[-1])
            leaves = [hashlib.sha256(leaves[i] + leaves[i + 1]).digest()
                      for i in range(0, len(leaves), 2)]
        assert leaves[0].hex() == mint["merkle_root"]
