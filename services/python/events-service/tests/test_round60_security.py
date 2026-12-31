"""Round 60 tests: the seven red-team hardening workstreams.

W1 verified staff identity (ffid tokens, header fallback env-gated)
W2 signing-key revocation
W3 outbox hash chain
W4 public-oracle rate limiting
W5 settlement holdback + corroborated swap reports
W6 HMAC-keyed PII hashing
W7 gate device enrollment + manifest protection
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402
from app import identity, ratelimit  # noqa: E402
from app.pii import pii_hash  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events60"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    ratelimit.reset_for_tests()
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _event(client):
    return client.post("/v1/events", headers=H(), json={
        "name": "Arena Night", "capacity": 5000}).json()["event_id"]


def _bound_terminal(client, event_id):
    m = client.post("/v1/merchants", headers=H(), json={
        "name": "Balogun Fabrics", "stall_ref": "stall-42"}).json()
    t = client.post("/v1/terminals", headers=H(), json={
        "serial": "POS-001", "settlement_account": "acct-hash-1"}).json()
    tid = t.get("terminal_id") or t.get("id")
    client.post(f"/v1/terminals/{tid}:bind", headers=H(), json={
        "merchant_id": m["merchant_id"], "event_id": event_id})
    return m["merchant_id"], tid


class TestW1Identity:
    def test_header_auth_blocked_without_dev_flag(self, client, monkeypatch):
        monkeypatch.delenv("FF_DEV_HEADER_AUTH", raising=False)
        eid = _event(client)  # plain routes still work (internal token)
        r = client.get("/v1/settlement/ready", headers=H())
        assert r.status_code == 403
        assert "ffid" in r.json()["detail"]
        monkeypatch.setenv("FF_DEV_HEADER_AUTH", "1")

    def test_identity_token_grants_privileged(self, client, monkeypatch):
        monkeypatch.delenv("FF_DEV_HEADER_AUTH", raising=False)
        tok = client.post("/v1/identity/token", headers=H(), json={
            "staff_id": "mgr-1", "role": "manager"}).json()["identity_token"]
        assert tok.startswith("ffid.")
        r = client.get("/v1/settlement/ready", headers={
            "X-Internal-Token": TOKEN, "X-Tenant-ID": "acme",
            "Authorization": f"Bearer {tok}"})
        assert r.status_code == 200
        monkeypatch.setenv("FF_DEV_HEADER_AUTH", "1")

    def test_staff_role_token_denied_privileged(self, client):
        tok = client.post("/v1/identity/token", headers=H(), json={
            "staff_id": "usher-1", "role": "staff"}).json()["identity_token"]
        r = client.get("/v1/settlement/ready", headers={
            "X-Internal-Token": TOKEN, "X-Tenant-ID": "acme",
            "Authorization": f"Bearer {tok}"})
        assert r.status_code == 403

    def test_forged_and_expired_tokens_rejected(self, client):
        r = client.get("/v1/settlement/ready", headers={
            "X-Internal-Token": TOKEN, "X-Tenant-ID": "acme",
            "Authorization": "Bearer ffid.Zm9v.Zm9v"})
        assert r.status_code == 401
        import json, time, hmac, hashlib
        claims = {"staff_id": "a", "role": "admin", "tenant": "acme",
                  "exp": int(time.time()) - 10}
        body = identity._b64e(json.dumps(claims).encode())
        sig = identity._b64e(hmac.new(identity._secret(), body.encode(),
                                      hashlib.sha256).digest())
        tok = f"ffid.{body}.{sig}"
        r = client.get("/v1/settlement/ready", headers={
            "X-Internal-Token": TOKEN, "X-Tenant-ID": "acme",
            "Authorization": f"Bearer {tok}"})
        assert r.status_code == 401

    def test_cross_tenant_token_rejected(self, client):
        tok = client.post("/v1/identity/token", headers=H("acme"), json={
            "staff_id": "mgr-1", "role": "admin"}).json()["identity_token"]
        r = client.get("/v1/settlement/ready", headers={
            "X-Internal-Token": TOKEN, "X-Tenant-ID": "other-tenant",
            "Authorization": f"Bearer {tok}"})
        assert r.status_code == 403


class TestW2KeyRevocation:
    def _ticket_code(self, client):
        eid = _event(client)
        tid = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                          json={"count": 1, "unit_price_kobo": 100,
                                "idempotency_key": "w2-mint-1"}
                          ).json()["ticket_ids"][0]
        client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                    json={"owner_kyc_id": "b1",
                          "idempotency_key": "w2-sell-1"})
        return client.post(f"/v1/tickets/{tid}:code", headers=H(),
                           json={}).json()["signed_code"]

    def test_revoked_key_kills_its_codes(self, client):
        code = self._ticket_code(client)
        ok = client.get("/v1/public/verify", params={"code": code}).json()
        assert ok["signature"] == "valid"
        kid = client.get("/v1/keys/public", headers=H()
                         ).json()["keys"][0]["key_id"]
        client.post(f"/v1/keys/{kid}:revoke", headers=H())
        r = client.get("/v1/public/verify", params={"code": code}).json()
        assert r["verdict"] == "reject"
        assert "revoked" in r["detail"]

    def test_retired_keys_still_verify(self, client):
        code = self._ticket_code(client)
        client.post("/v1/keys:rotate", headers=H())
        r = client.get("/v1/public/verify", params={"code": code}).json()
        assert r["signature"] == "valid"


class TestW3OutboxChain:
    def test_chain_verifies(self, client):
        _event(client)
        r = client.get("/v1/outbox/verify-chain", headers=H()).json()
        assert r["ok"] is True

    def test_tampering_breaks_chain(self, client, db):
        eid = _event(client)
        m_id, tid = _bound_terminal(client, eid)
        client.post("/v1/public/pay/confirm", json={
            "terminal_id": tid, "merchant_id": m_id, "tenant_id": "acme",
            "amount_kobo": 1000})
        assert db.query_one("SELECT count(*) n FROM ff_outbox")["n"] >= 1
        db.execute("UPDATE ff_outbox SET payload = "
                   "cast('{\"evil\": true}' as jsonb)")
        r = client.get("/v1/outbox/verify-chain", headers=H()).json()
        assert r["ok"] is False
        assert "tampered" in r["detail"]

    def test_deletion_breaks_chain(self, client, db):
        eid = _event(client)
        m_id, tid = _bound_terminal(client, eid)
        for amt in (1000, 2000):
            client.post("/v1/public/pay/confirm", json={
                "terminal_id": tid, "merchant_id": m_id,
                "tenant_id": "acme", "amount_kobo": amt})
        rows = db.query("SELECT id FROM ff_outbox ORDER BY seq")
        assert len(rows) >= 2
        db.execute("DELETE FROM ff_outbox WHERE id = :i",
                   {"i": rows[0]["id"]})
        r = client.get("/v1/outbox/verify-chain", headers=H()).json()
        assert r["ok"] is False


class TestW4RateLimit:
    def test_public_verify_rate_limited(self, client, monkeypatch):
        monkeypatch.setenv("FF_PUBLIC_RATE_LIMIT", "5")
        headers = {"X-Forwarded-For": "203.0.113.9"}
        code = "FF1.eyJ0biI6ImFjbWUifQ.ZmFrZQ"
        for _ in range(5):
            client.get("/v1/public/verify", params={"code": code},
                       headers=headers)
        r = client.get("/v1/public/verify", params={"code": code},
                       headers=headers)
        assert r.status_code == 429

    def test_other_source_unaffected(self, client, monkeypatch):
        monkeypatch.setenv("FF_PUBLIC_RATE_LIMIT", "3")
        code = "FF1.eyJ0biI6ImFjbWUifQ.ZmFrZQ"
        for _ in range(3):
            client.get("/v1/public/verify", params={"code": code},
                       headers={"X-Forwarded-For": "198.51.100.1"})
        r = client.get("/v1/public/verify", params={"code": code},
                       headers={"X-Forwarded-For": "198.51.100.2"})
        assert r.status_code != 429


class TestW5Payments:
    def test_holdback_blocks_immediate_settlement(self, client):
        eid = _event(client)
        m_id, tid = _bound_terminal(client, eid)
        c = client.post("/v1/public/pay/confirm", json={
            "terminal_id": tid, "merchant_id": m_id, "tenant_id": "acme",
            "amount_kobo": 500000}).json()
        assert c["status"] == "confirmed"
        assert "settleable_after" in c
        ready = client.get("/v1/settlement/ready", headers=H()).json()
        assert all(s["merchant_id"] != m_id for s in ready["settleable"])

    def test_settlement_after_holdback_window(self, client, db):
        eid = _event(client)
        m_id, tid = _bound_terminal(client, eid)
        client.post("/v1/public/pay/confirm", json={
            "terminal_id": tid, "merchant_id": m_id, "tenant_id": "acme",
            "amount_kobo": 500000})
        db.execute("UPDATE ev_payment_intents SET holdback_until = :p",
                   {"p": "2000-01-01T00:00:00+00:00"})
        ready = client.get("/v1/settlement/ready", headers=H()).json()
        assert int(ready["settleable"][0]["amount_kobo"]) == 500000

    def test_single_report_unverified_corroboration_confirms(self, client):
        eid = _event(client)
        m_id, tid = _bound_terminal(client, eid)
        body = {"terminal_id": tid, "merchant_id": m_id,
                "tenant_id": "acme"}
        client.post("/v1/public/pay/report-wrong-merchant", json=body,
                    headers={"X-Forwarded-For": "10.0.0.1"})
        alerts = client.get(f"/v1/events/{eid}/swap-alerts",
                            headers=H()).json()
        assert alerts["swap_suspects"][0]["severity"] == "unverified"
        # same source reporting again does NOT corroborate
        client.post("/v1/public/pay/report-wrong-merchant", json=body,
                    headers={"X-Forwarded-For": "10.0.0.1"})
        # a genuinely different reporter does
        client.post("/v1/public/pay/report-wrong-merchant", json=body,
                    headers={"X-Forwarded-For": "10.0.0.2",
                             "User-Agent": "other-device"})
        alerts = client.get(f"/v1/events/{eid}/swap-alerts",
                            headers=H()).json()
        s = alerts["swap_suspects"][0]
        assert s["distinct_reporters"] >= 2
        assert s["severity"] == "confirmed"


class TestW6PII:
    def test_hmac_not_bare_sha256(self):
        import hashlib
        h = pii_hash("+2348012345678")
        assert h != hashlib.sha256(b"+2348012345678").hexdigest()
        assert h == pii_hash("+2348012345678")  # stable

    def test_key_change_changes_hash(self, monkeypatch):
        h1 = pii_hash("+2348012345678")
        monkeypatch.setenv("FF_PII_HMAC_KEY", "another-key")
        assert pii_hash("+2348012345678") != h1


class TestW7Devices:
    def test_enrolled_device_required_once_adopted(self, client):
        eid = _event(client)
        # no devices enrolled -> staff path still works (opt-in adoption)
        assert client.get(f"/v1/events/{eid}/manifest",
                          headers=H()).status_code == 200
        d = client.post("/v1/gate/devices", headers=H(),
                        json={"label": "Gate A phone"}).json()
        # now enrollment is adopted: device-less fetch refused
        assert client.get(f"/v1/events/{eid}/manifest",
                          headers=H()).status_code == 403
        ok = client.get(f"/v1/events/{eid}/manifest",
                        headers={**H(), "X-Device-Id": d["device_id"]})
        assert ok.status_code == 200

    def test_suspended_device_refused(self, client):
        eid = _event(client)
        d = client.post("/v1/gate/devices", headers=H(),
                        json={"label": "Gate B phone"}).json()
        client.post(f"/v1/gate/devices/{d['device_id']}:status",
                    headers=H(), json={"status": "suspended"})
        r = client.get(f"/v1/events/{eid}/manifest",
                       headers={**H(), "X-Device-Id": d["device_id"]})
        assert r.status_code == 403
        assert "suspended" in r.json()["detail"]
