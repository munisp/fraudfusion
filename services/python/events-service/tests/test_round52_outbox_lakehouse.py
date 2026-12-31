"""Round 52 tests: transactional outbox, publisher (fail-closed, replay-safe),
lakehouse jsonl export (incremental, partition layout)."""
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
from app import publisher, lakehouse, outbox  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events52"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


_run = 0


def _admit_one(client):
    global _run
    _run += 1
    k = f"ob{_run}"
    ev = client.post("/v1/events", headers=H(), json={
        "name": "Stream Show", "starts_at": "2027-06-01T18:00:00Z",
        "capacity": 10}).json()
    mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                       headers=H(), json={"count": 1, "unit_price_kobo": 100,
                                          "idempotency_key": k}).json()
    tid = mint["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
        "owner_kyc_id": "k", "idempotency_key": f"{k}-sell"})
    client.post(f"/v1/events/{ev['event_id']}/gate:scan", headers=H(), json={
        "gate_id": "g1", "scans": [{"serial": tid,
                                    "client_scan_id": f"{k}-scan",
                                    "latitude": 6.5, "longitude": 3.4}]})
    return tid


class CollectingSender:
    def __init__(self, fail=False):
        self.sent = []
        self.fail = fail

    def send(self, topic, key, value):
        if self.fail:
            raise ConnectionError("broker down")
        self.sent.append((topic, key, value))


class TestOutboxEmission:
    def test_mint_and_scan_emit_events(self, client, db):
        tid = _admit_one(client)
        rows = db.query(
            "SELECT event_type, entity_id, payload FROM ff_outbox"
            " ORDER BY seq")
        types = [r["event_type"] for r in rows]
        assert "tickets.minted" in types
        assert "gate.scan.admitted" in types
        scan = [r for r in rows
                if r["event_type"] == "gate.scan.admitted"][0]
        assert scan["entity_id"] == tid
        payload = scan["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        assert abs(payload["latitude"] - 6.5) < 0.001

    def test_vertical_events_emit(self, client, db):
        el = client.post("/v1/elections", headers=H(),
                         json={"name": "E"}).json()
        d = client.post(f"/v1/elections/{el['election_id']}/delegates",
                        headers=H(), json={"delegate_ref": "D",
                                           "full_name": "N",
                                           "phone": "0801"}).json()
        client.post(f"/v1/elections/{el['election_id']}/ballots",
                    headers=H(), json={
                        "credential_code": d["credential_code"],
                        "choice": "x"})
        types = [r["event_type"] for r in db.query(
            "SELECT event_type FROM ff_outbox")]
        assert "voting.ballot_cast" in types


class TestPublisher:
    def test_publish_marks_rows(self, client, db):
        _admit_one(client)
        sender = CollectingSender()
        r = publisher.publish_pending(db, sender=sender)
        assert r["published"] == 2 and r["failed"] == 0
        assert len(sender.sent) == 2
        topic, key, value = sender.sent[0]
        assert topic == "fraudfusion-events" and key.startswith("acme:")
        assert json.loads(value)["tenant_id"] == "acme"
        # replay: nothing left
        assert publisher.publish_pending(db, sender=sender)["published"] == 0

    def test_sender_failure_leaves_unpublished(self, client, db):
        _admit_one(client)
        r = publisher.publish_pending(db, sender=CollectingSender(fail=True))
        assert r["published"] == 0 and r["failed"] == 2
        assert len(outbox.pending(db)) == 2  # retried next pass

    def test_publish_route_fail_closed_without_broker(self, client):
        r = client.post("/v1/analytics:publish", headers=H())
        assert r.status_code == 503  # honest: no broker configured


class TestLakehouseExport:
    def test_export_partition_layout_and_incremental(self, client, db,
                                                     tmp_path):
        _admit_one(client)
        r1 = lakehouse.export_jsonl(db, tenant_id="acme",
                                    out_dir=str(tmp_path))
        assert r1["exported"] == 2
        f = tmp_path / "gate.scan.admitted"
        assert f.is_dir()
        lines = list(f.glob("*.jsonl"))[0].read_text().splitlines()
        ev = json.loads(lines[0])
        assert ev["event_type"] == "gate.scan.admitted"
        # incremental: second run exports nothing new
        r2 = lakehouse.export_jsonl(db, tenant_id="acme",
                                    out_dir=str(tmp_path))
        assert r2["exported"] == 0
        # new activity exports only the delta
        _admit_one(client)
        r3 = lakehouse.export_jsonl(db, tenant_id="acme",
                                    out_dir=str(tmp_path))
        assert r3["exported"] == 2

    def test_export_route(self, client, tmp_path):
        _admit_one(client)
        r = client.post("/v1/analytics:export", headers=H(),
                        json={"out_dir": str(tmp_path)})
        assert r.status_code == 200 and r.json()["exported"] == 2
        st = client.get("/v1/analytics/outbox", headers=H()).json()
        assert st["total"] == 2 and st["pending"] == 2  # export ≠ publish
