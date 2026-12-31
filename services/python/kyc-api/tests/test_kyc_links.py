"""Tests for no-code KYC links (Round 34, R5).

Covers: create (raw token once, hash-only at rest), resolve, submit
(atomic use-cap), expiry, revocation, unknown token, tenant isolation.
Embedded PostgreSQL via clone_migrated; auth stubbed via overrides.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.auth import Principal, get_current_principal
from app.db import Database, get_db, reset_db_for_tests
from app.main import create_app
from app.identity import luhn_checksum_ok
from embedded_pg import clone_migrated


def _valid_bvn() -> str:
    base = "2234567890"
    for d in range(10):
        candidate = base + str(d)
        if luhn_checksum_ok(candidate):
            return candidate
    raise AssertionError("no luhn-valid suffix found")


BVN = _valid_bvn()

CALLER = Principal(sub="link-ops-1", username="ops", roles={"kyc_operator"})
OTHER_TENANT_CALLER = Principal(sub="link-ops-2", username="ops2",
                                roles={"kyc_operator"})
OTHER_TENANT_CALLER.tenant_id = "tenant-b"  # type: ignore[attr-defined]
CALLER.tenant_id = "tenant-a"  # type: ignore[attr-defined]

# A basic verification honestly requires at least one government id (BVN/NIN)
# for tier assignment — the hosted flow carries the same evidence contract.
SUBMIT = {"first_name": "Chinedu", "last_name": "Okafor", "bvn": BVN}


@pytest.fixture()
def db(tmp_path):
    database = Database(database_url=clone_migrated("kyc"))
    yield database
    reset_db_for_tests(None)


def make_client(db, principal=CALLER):
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_principal] = lambda: principal
    return TestClient(app)


def create_link(client, **body):
    payload = {"level": "basic", "label": "onboarding", "max_uses": 1,
               "ttl_hours": 24}
    payload.update(body)
    resp = client.post("/api/v1/kyc/links", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


class TestCreateLink:
    def test_token_returned_once_and_hashed_at_rest(self, db):
        client = make_client(db)
        data = create_link(client)
        assert data["token"] and data["hosted_url"].endswith(data["token"])
        assert data["link_id"].startswith("kyl_")
        row = db.query_one("SELECT * FROM kyc_links WHERE id = :id",
                           {"id": data["link_id"]})
        assert row["token_hash"] == hashlib.sha256(
            data["token"].encode()).hexdigest()
        assert data["token"] not in str(row)
        # The raw token is never re-exposed on list.
        listing = client.get("/api/v1/kyc/links").json()
        assert all("token" not in item for item in listing)

    def test_tenant_recorded(self, db):
        client = make_client(db)
        data = create_link(client)
        row = db.query_one("SELECT tenant_id FROM kyc_links WHERE id = :id",
                           {"id": data["link_id"]})
        assert row["tenant_id"] == "tenant-a"


class TestResolveAndSubmit:
    def test_resolve_shows_level_and_remaining(self, db):
        client = make_client(db)
        data = create_link(client, max_uses=3)
        resp = client.get(f"/api/v1/kyc/link-session/{data['token']}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["level"] == "basic"
        assert body["remaining_uses"] == 3

    def test_submit_consumes_use_and_runs_pipeline(self, db):
        client = make_client(db)
        data = create_link(client, max_uses=1)
        resp = client.post(
            f"/api/v1/kyc/link-session/{data['token']}/submit", json=SUBMIT)
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["request_id"] and body["status"] and body["level"] == "basic"
        row = db.query_one("SELECT uses FROM kyc_links WHERE id = :id",
                           {"id": data["link_id"]})
        assert row["uses"] == 1

    def test_use_cap_enforced(self, db):
        client = make_client(db)
        data = create_link(client, max_uses=1)
        first = client.post(
            f"/api/v1/kyc/link-session/{data['token']}/submit", json=SUBMIT)
        assert first.status_code == 201
        second = client.post(
            f"/api/v1/kyc/link-session/{data['token']}/submit", json=SUBMIT)
        assert second.status_code == 410
        assert "no remaining uses" in second.json()["detail"]


class TestInactiveLinks:
    def test_expired_link_is_gone(self, db):
        client = make_client(db)
        data = create_link(client, ttl_hours=1)
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        db.execute("UPDATE kyc_links SET expires_at = :exp WHERE id = :id",
                   {"exp": past, "id": data["link_id"]})
        resp = client.get(f"/api/v1/kyc/link-session/{data['token']}")
        assert resp.status_code == 410
        assert "expired" in resp.json()["detail"]
        sub = client.post(
            f"/api/v1/kyc/link-session/{data['token']}/submit", json=SUBMIT)
        assert sub.status_code == 410

    def test_revoked_link_is_gone(self, db):
        client = make_client(db)
        data = create_link(client)
        resp = client.post(f"/api/v1/kyc/links/{data['link_id']}/revoke")
        assert resp.status_code == 200 and resp.json()["revoked"] is True
        gone = client.get(f"/api/v1/kyc/link-session/{data['token']}")
        assert gone.status_code == 410 and "revoked" in gone.json()["detail"]

    def test_unknown_token_is_404(self, db):
        client = make_client(db)
        resp = client.get(f"/api/v1/kyc/link-session/{'ab' * 32}")
        assert resp.status_code == 404


class TestTenantIsolation:
    def test_list_scoped_to_tenant(self, db):
        client_a = make_client(db, CALLER)
        create_link(client_a, label="alpha")
        client_b = make_client(db, OTHER_TENANT_CALLER)
        create_link(client_b, label="beta")
        labels_a = {l["label"] for l in client_a.get("/api/v1/kyc/links").json()}
        labels_b = {l["label"] for l in client_b.get("/api/v1/kyc/links").json()}
        assert labels_a == {"alpha"}
        assert labels_b == {"beta"}

    def test_cannot_revoke_other_tenants_link(self, db):
        client_a = make_client(db, CALLER)
        data = create_link(client_a)
        client_b = make_client(db, OTHER_TENANT_CALLER)
        resp = client_b.post(f"/api/v1/kyc/links/{data['link_id']}/revoke")
        assert resp.status_code == 404
        # Link still active for its own tenant.
        assert client_a.get(
            f"/api/v1/kyc/link-session/{data['token']}").status_code == 200
