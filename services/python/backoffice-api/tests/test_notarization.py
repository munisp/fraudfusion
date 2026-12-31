"""Tests for audit-chain notarization (Round 34, R10).

Covers: chain-head computation, honest unavailable when no external ledger
is configured, stub-adapter anchoring, anchor history, match/diverged/
unanchored verification, empty-chain honesty, endpoint RBAC.
Embedded PostgreSQL via clone_migrated.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import audit as audit_ledger
from app import notarization
from app.auth import Principal, get_principal
from app.db import Database, get_db, reset_db_for_tests
from app.main import create_app
from embedded_pg import clone_migrated

OPS = Principal(sub="ops-1", email="ops@ff.io", name="Ops",
                roles={"backoffice_ops"}, tenant_id="default", jti="j1", iat=100)
VIEWER = Principal(sub="view-1", email="v@ff.io", name="Viewer",
                   roles={"backoffice_viewer"}, tenant_id="default",
                   jti="j2", iat=100)


class StubAdapter:
    """Deterministic external ledger for tests."""
    ledger = "opentimestamps"

    def anchor(self, digest: str) -> str:
        return f"ots-receipt-{digest[:16]}"


@pytest.fixture()
def db(tmp_path):
    database = Database(database_url=clone_migrated("backoffice"))
    yield database
    reset_db_for_tests(None)


def make_client(db, principal=OPS):
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_principal] = lambda: principal
    return TestClient(app, raise_server_exceptions=False)


def seed_chain(db, tenant="default", events=2):
    for i in range(events):
        audit_ledger.append_event(
            db, tenant_id=tenant, event_type="test.event", severity="info",
            actor_id="tester", actor_type="user", actor_ip=None,
            resource_type="test", resource_id=f"r-{i}", action="create",
            outcome="success", details={"i": i})


class TestChainHead:
    def test_empty_chain(self, db):
        head = notarization.compute_chain_head(db)
        assert head == {"chain_head": None, "entry_count": 0}

    def test_head_is_latest_entry(self, db):
        seed_chain(db, events=3)
        head = notarization.compute_chain_head(db)
        last = db.query_one("SELECT entry_hash FROM backoffice_audit_ledger"
                            " ORDER BY id DESC LIMIT 1")
        assert head["chain_head"] == last["entry_hash"]
        assert head["entry_count"] == 3


class TestNotarize:
    def test_empty_chain_reports_unavailable(self, db):
        result = notarization.notarize(db, "default", "tester",
                                       adapter=StubAdapter())
        assert result["status"] == "unavailable"
        assert "empty" in result["reason"]

    def test_honest_internal_when_no_ledger_configured(self, db, monkeypatch):
        monkeypatch.delenv("OTS_CALENDAR_URL", raising=False)
        seed_chain(db)
        result = notarization.notarize(db, "default", "tester")
        assert result["status"] == "recorded_internal"
        assert result["ledger"] == "internal"
        assert "internal-only" in result["anchor_ref"]
        assert "OTS_CALENDAR_URL unset" in result["anchor_ref"]

    def test_external_anchor_recorded(self, db):
        seed_chain(db)
        result = notarization.notarize(db, "default", "tester",
                                       adapter=StubAdapter())
        assert result["status"] == "anchored"
        assert result["ledger"] == "opentimestamps"
        assert result["anchor_ref"].startswith("ots-receipt-")
        row = db.query_one("SELECT * FROM audit_chain_anchors"
                           " WHERE tenant_id = 'default'")
        assert row["chain_head"] == result["chain_head"]

    def test_unreachable_calendar_is_honest_unavailable(self, db, monkeypatch):
        monkeypatch.setenv("OTS_CALENDAR_URL", "http://127.0.0.1:1")
        seed_chain(db)
        result = notarization.notarize(db, "default", "tester")
        assert result["status"] == "recorded_internal"
        assert "calendar unreachable" in result["anchor_ref"]


class TestVerify:
    def test_unanchored(self, db):
        seed_chain(db)
        assert notarization.verify_latest_anchor(db, "default")["status"] \
            == "unanchored"

    def test_match_when_chain_unchanged(self, db):
        seed_chain(db)
        notarization.notarize(db, "default", "tester", adapter=StubAdapter())
        result = notarization.verify_latest_anchor(db, "default")
        assert result["status"] == "match"
        assert result["entries_since_anchor"] == 0

    def test_diverged_after_new_events(self, db):
        seed_chain(db)
        notarization.notarize(db, "default", "tester", adapter=StubAdapter())
        seed_chain(db, events=1)  # chain head moves past the anchor
        result = notarization.verify_latest_anchor(db, "default")
        assert result["status"] == "diverged"
        assert result["entries_since_anchor"] == 1


class TestEndpoints:
    def test_notarize_endpoint_records_and_audits(self, db):
        seed_chain(db)
        client = make_client(db)
        resp = client.post("/api/v1/backoffice/audit/notarize")
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] in {"anchored", "recorded_internal"}
        anchors = client.get("/api/v1/backoffice/audit/anchors")
        assert anchors.status_code == 200
        assert len(anchors.json()) >= 1

    def test_verify_endpoint(self, db):
        seed_chain(db)
        client = make_client(db)
        client.post("/api/v1/backoffice/audit/notarize")
        resp = client.get("/api/v1/backoffice/audit/anchors/verify")
        assert resp.status_code == 200
        assert resp.json()["status"] in {"match", "diverged"}

    def test_viewer_denied(self, db):
        client = make_client(db, VIEWER)
        assert client.post("/api/v1/backoffice/audit/notarize").status_code == 403
        assert client.get("/api/v1/backoffice/audit/anchors").status_code == 403
