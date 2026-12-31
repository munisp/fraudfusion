"""Round 63 tests: consumer offline verifier PWA + public key distribution."""
from __future__ import annotations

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
from app import ratelimit  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events63"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    ratelimit.reset_for_tests()
    return TestClient(create_app())


def H(tenant="acme"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": "s1", "X-Staff-Role": "admin"}


class TestPublicKeys:
    def test_public_keys_need_no_internal_token(self, client):
        # create a key via the staff path
        client.post("/v1/keys:ensure", headers=H())
        r = client.get("/v1/public/keys", params={"tenant": "acme"})
        assert r.status_code == 200
        keys = r.json()["keys"]
        assert keys and keys[0]["key_id"].startswith("key_")
        assert "public_key" in keys[0]
        assert "private" not in json.dumps(r.json()).lower()

    def test_revoked_status_is_published(self, client):
        client.post("/v1/keys:ensure", headers=H())
        kid = client.get("/v1/keys/public", headers=H()
                         ).json()["keys"][0]["key_id"]
        client.post(f"/v1/keys/{kid}:revoke", headers=H())
        r = client.get("/v1/public/keys", params={"tenant": "acme"})
        assert any(k["status"] == "revoked" for k in r.json()["keys"])

    def test_tenant_required(self, client):
        assert client.get("/v1/public/keys").status_code in (400, 422)


class TestVerifierPWA:
    def test_page_served(self, client):
        r = client.get("/verifier")
        assert r.status_code == 200
        assert "serviceWorker" in r.text
        assert "Ed25519" in r.text  # on-device verification
        assert "/v1/public/keys" in r.text

    def test_service_worker_served_with_cache_rules(self, client):
        r = client.get("/verifier-sw.js")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("application/javascript")
        assert "/v1/public/keys" in r.text      # network-first key refresh
        assert "caches.open" in r.text          # offline shell cache

    def test_manifest_valid_and_standalone(self, client):
        r = client.get("/verifier.webmanifest")
        assert r.status_code == 200
        m = json.loads(r.text)
        assert m["display"] == "standalone"
        assert m["start_url"] == "/verifier"
        assert m["icons"]

    def test_icon_served(self, client):
        r = client.get("/verifier-icon.svg")
        assert r.status_code == 200
        assert "<svg" in r.text

    def test_pwa_routes_rate_limited(self, client, monkeypatch):
        monkeypatch.setenv("FF_PUBLIC_RATE_LIMIT", "2")
        ip = {"X-Forwarded-For": "192.0.2.44"}
        client.get("/verifier", headers=ip)
        client.get("/verifier", headers=ip)
        assert client.get("/verifier", headers=ip).status_code == 429
