"""Round 46 tests: Ed25519-signed ticket & product codes."""
from __future__ import annotations

import base64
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

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events46"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _sold_ticket(client):
    ev = client.post("/v1/events", headers=H(), json={
        "name": "Concert", "venue": "Arena",
        "starts_at": "2027-01-01T18:00:00Z", "capacity": 10}).json()
    mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                       headers=H(), json={"count": 2, "unit_price_kobo": 1000,
                                          "idempotency_key": "mint-c1"}).json()
    tid = mint["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
        "owner_kyc_id": "kyc-buyer-1", "idempotency_key": "sell-c1"})
    return {"ticket_id": tid}


class TestKeys:
    def test_ensure_idempotent(self, client):
        a = client.post("/v1/keys:ensure", headers=H()).json()
        b = client.post("/v1/keys:ensure", headers=H()).json()
        assert a["key_id"] == b["key_id"]
        assert a["algo"] == "ed25519"

    def test_rotation_keeps_old_key_listed(self, client):
        a = client.post("/v1/keys:ensure", headers=H()).json()
        r = client.post("/v1/keys:rotate", headers=H()).json()
        assert r["key_id"] != a["key_id"]
        pub = client.get("/v1/keys/public", headers=H()).json()
        statuses = {k["key_id"]: k["status"] for k in pub["keys"]}
        assert statuses[a["key_id"]] == "retired"
        assert statuses[r["key_id"]] == "active"

    def test_one_active_key_invariant(self, client, db):
        client.post("/v1/keys:ensure", headers=H())
        client.post("/v1/keys:rotate", headers=H())
        n = db.query_one(
            "SELECT count(*) AS n FROM iv_signing_keys"
            " WHERE tenant_id = 'acme' AND status = 'active'")
        assert n["n"] == 1


class TestTicketCodes:
    def test_issue_and_verify_admit(self, client):
        sale = _sold_ticket(client)
        c = client.post(f"/v1/tickets/{sale['ticket_id']}:code",
                        headers=H()).json()
        assert c["signed_code"].startswith("FF1.")
        # re-issue is stable — same code every time (printable once)
        c2 = client.post(f"/v1/tickets/{sale['ticket_id']}:code",
                         headers=H()).json()
        assert c2["signed_code"] == c["signed_code"]
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": c["signed_code"]}).json()
        assert v["signature"] == "valid" and v["verdict"] == "admit"

    def test_tampered_payload_rejected(self, client):
        sale = _sold_ticket(client)
        code = client.post(f"/v1/tickets/{sale['ticket_id']}:code",
                           headers=H()).json()["signed_code"]
        ver, body, sig = code.split(".")
        payload = json.loads(base64.urlsafe_b64decode(body + "=="))
        payload["id"] = "tkt_other"  # try to point it at another ticket
        forged_body = base64.urlsafe_b64encode(
            json.dumps(payload).encode()).rstrip(b"=").decode()
        forged = f"{ver}.{forged_body}.{sig}"
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": forged}).json()
        assert v["signature"] == "invalid" and v["verdict"] == "reject"

    def test_malformed_code_422(self, client):
        r = client.post("/v1/codes:verify", headers=H(),
                        json={"code": "not-a-code"})
        assert r.status_code == 422

    def test_state_binding_voided_ticket_rejected(self, client):
        sale = _sold_ticket(client)
        code = client.post(f"/v1/tickets/{sale['ticket_id']}:code",
                           headers=H()).json()["signed_code"]
        client.post(f"/v1/tickets/{sale['ticket_id']}:void", headers=H(),
                    json={"reason": "test"})
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": code}).json()
        assert v["signature"] == "valid"  # crypto fine…
        assert v["verdict"] == "reject_voided"  # …but state says no

    def test_rotated_key_still_verifies_outstanding_code(self, client):
        sale = _sold_ticket(client)
        code = client.post(f"/v1/tickets/{sale['ticket_id']}:code",
                           headers=H()).json()["signed_code"]
        client.post("/v1/keys:rotate", headers=H())
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": code}).json()
        assert v["signature"] == "valid" and v["verdict"] == "admit"

    def test_cross_tenant_code_rejected(self, client):
        sale = _sold_ticket(client)
        code = client.post(f"/v1/tickets/{sale['ticket_id']}:code",
                           headers=H()).json()["signed_code"]
        v = client.post("/v1/codes:verify", headers=H(tenant="other"),
                        json={"code": code}).json()
        assert v["verdict"] == "reject"


class TestUnitCodes:
    def _unit(self, client, lot_code="L1"):
        lot = client.post("/v1/lots", headers=H(), json={
            "product": "Gin 75cl", "lot_code": lot_code,
            "supplier_id": "sup-1", "qty": 100}).json()
        minted = client.post(f"/v1/lots/{lot['lot_id']}/units:mint",
                             headers=H(), json={"count": 3}).json()
        return lot["lot_id"], minted["unit_codes"][0]

    def test_signed_unit_verifies_genuine(self, client):
        _, unit_code = self._unit(client)
        c = client.post("/v1/units:signed-code", headers=H(),
                        json={"unit_code": unit_code}).json()
        assert c["signed_code"].startswith("FF1.")
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": c["signed_code"]}).json()
        assert v["signature"] == "valid"
        assert v["verdict"] in ("genuine", "suspicious_clone_pattern")

    def test_signed_unit_stop_sale_on_isolated_lot(self, client):
        lot_id, unit_code = self._unit(client, lot_code="L2")
        c = client.post("/v1/units:signed-code", headers=H(),
                        json={"unit_code": unit_code}).json()
        client.post(f"/v1/lots/{lot_id}:isolate", headers=H(), json={})
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": c["signed_code"]}).json()
        assert v["verdict"] == "stop_sale"

    def test_unknown_unit_code_404(self, client):
        r = client.post("/v1/units:signed-code", headers=H(),
                        json={"unit_code": "NOPE-1"})
        assert r.status_code == 404
