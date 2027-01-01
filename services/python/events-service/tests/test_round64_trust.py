"""Round 64 tests: trust layer for low-trust markets.

USSD channel, transparency metrics, merchant reputation, community trust
agents, escrow collection codes, local-language verifier UX.
"""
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
from app import ratelimit  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events64"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    ratelimit.reset_for_tests()
    return TestClient(create_app())


def H(tenant="acme"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": "s1", "X-Staff-Role": "admin"}


def _event(client):
    return client.post("/v1/events", headers=H(), json={
        "name": "E", "capacity": 100}).json()["event_id"]


def _sold_ticket_code(client, n=1):
    eid = _event(client)
    tid = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                      json={"count": 1, "unit_price_kobo": 100,
                            "idempotency_key": f"r64-mint-{n}"}
                      ).json()["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                json={"owner_kyc_id": "b1",
                      "idempotency_key": f"r64-sell-{n}"})
    return client.post(f"/v1/tickets/{tid}:code", headers=H(),
                       json={}).json()["signed_code"]


class TestUSSD:
    def ussd(self, client, text, session="s1"):
        r = client.post("/v1/ussd", json={
            "sessionId": session, "phoneNumber": "+234801",
            "text": text, "tenant_id": "acme"})
        assert r.status_code == 200
        return r.text

    def test_menu_flow(self, client):
        assert self.ussd(client, "").startswith("CON Welcome")
        assert "Paste the code" in self.ussd(client, "1")

    def test_verify_genuine_code_via_ussd(self, client):
        code = _sold_ticket_code(client)
        r = self.ussd(client, f"1*{code}")
        assert "GENUINE" in r

    def test_fake_code_via_ussd(self, client):
        r = self.ussd(client, "1*FF1.eyJ0biI6ImFjbWUifQ.ZmFrZQ")
        assert "FAKE" in r or "CAUTION" in r or "not a FraudFusion" in r

    def test_merchant_standing_via_ussd(self, client):
        client.post("/v1/merchants", headers=H(), json={
            "name": "Balogun Fabrics", "stall_ref": "stall-9"})
        assert "registered and active" in self.ussd(client, "3*stall-9")
        assert "Unknown merchant" in self.ussd(client, "3*stall-x")


class TestTransparency:
    def test_dashboard_counts_real_events(self, client):
        code = _sold_ticket_code(client)
        client.get("/v1/public/verify", params={"code": code})
        d = client.get("/v1/public/transparency",
                       params={"tenant": "acme"}).json()
        assert d["verifications_served"] >= 1
        assert d["verdicts_genuine"] >= 1
        assert d["methodology"]

    def test_dashboard_zero_state_honest(self, client):
        d = client.get("/v1/public/transparency",
                       params={"tenant": "acme"}).json()
        assert d["verifications_served"] == 0
        assert d["escrows"]["funded"] == 0


class TestReputation:
    def _merchant_with_payment(self, client):
        eid = _event(client)
        m = client.post("/v1/merchants", headers=H(), json={
            "name": "Balogun Fabrics", "stall_ref": "stall-42"}).json()
        t = client.post("/v1/terminals", headers=H(), json={
            "serial": "POS-9", "settlement_account": "acct-9"}).json()
        tid = t.get("terminal_id") or t.get("id")
        client.post(f"/v1/terminals/{tid}:bind", headers=H(), json={
            "merchant_id": m["merchant_id"], "event_id": eid})
        client.post("/v1/public/pay/confirm", json={
            "terminal_id": tid, "merchant_id": m["merchant_id"],
            "tenant_id": "acme", "amount_kobo": 250000})
        return m["merchant_id"]

    def test_score_reflects_track_record(self, client):
        mid = self._merchant_with_payment(client)
        r = client.get(f"/v1/public/merchants/{mid}/reputation",
                       params={"tenant": "acme"}).json()
        assert r["score"] == 51  # 50 base + 1 verified payment
        assert r["track_record"]["verified_payments"] == 1
        assert r["band"] == "building"

    def test_unknown_merchant_404(self, client):
        r = client.get("/v1/public/merchants/mch_nope/reputation",
                       params={"tenant": "acme"})
        assert r.status_code == 404


class TestAgents:
    def test_enroll_attest_public_card(self, client):
        a = client.post("/v1/agents", headers=H(), json={
            "name": "Mama Nkechi", "location": "Balogun Market, Lagos",
            "phone": "+2348012345678"}).json()
        assert a["status"] == "active"
        client.post(f"/v1/public/agents/{a['agent_id']}:attest", json={
            "tenant_id": "acme", "kind": "assisted_verify",
            "subject_ref": "tkt_demo"})
        card = client.get(f"/v1/public/agents/{a['agent_id']}",
                          params={"tenant": "acme"}).json()
        assert card["name"] == "Mama Nkechi"
        assert card["verifications_assisted"] == 1
        assert "phone" not in str(card).lower()

    def test_phone_stored_hashed(self, client, db):
        client.post("/v1/agents", headers=H(), json={
            "name": "Agent X", "phone": "+2348012345678"})
        row = db.query_one("SELECT phone_h FROM ev_trust_agents")
        assert row["phone_h"] != "+2348012345678"
        assert len(row["phone_h"]) == 64  # hmac-sha256 hex


class TestEscrowCollectionCode:
    def test_collection_code_releases(self, client):
        eid = client.post("/v1/escrows", headers=H(), json={
            "buyer_ref": "buyer-1", "seller_ref": "seller-1",
            "amount_kobo": 250000, "condition_desc": "pickup at stall",
            "idempotency_key": "r64-esc-1"}).json()["escrow_id"]
        cc = client.post(f"/v1/escrows/{eid}:collection-code",
                         headers=H()).json()
        assert cc["collection_code"].startswith("FF1.")
        r = client.post("/v1/escrows:release-with-code", headers=H(),
                        json={"code": cc["collection_code"]}).json()
        assert r["state"] == "released"

    def test_forged_code_cannot_release(self, client):
        eid = client.post("/v1/escrows", headers=H(), json={
            "buyer_ref": "buyer-1", "seller_ref": "seller-1",
            "amount_kobo": 250000, "condition_desc": "pickup",
            "idempotency_key": "r64-esc-2"}).json()["escrow_id"]
        r = client.post("/v1/escrows:release-with-code", headers=H(),
                        json={"code": "FF1.eyJ0biI6ImFjbWUifQ.ZmFrZQ"})
        assert r.status_code == 403
        # still funded — money safe
        d = client.get("/v1/public/transparency",
                       params={"tenant": "acme"}).json()
        assert d["escrows"]["funded"] == 1


class TestI18nVerifier:
    def test_verifier_has_local_languages(self, client):
        r = client.get("/verifier")
        for code in ("pcm", "ha", "yo", "ig"):
            assert f'value="{code}"' in r.text
        assert "I18N" in r.text
