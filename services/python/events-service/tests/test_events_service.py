"""Events & Hospitality service tests (TestClient, embedded PostgreSQL).

Covers the fraud scenarios the vertical exists for:
- ticket refund fraud (refund released only when attendance is disproven;
  one refund per ticket, ever; attended tickets non-refundable)
- wristband resale / admission without sale / double scan (gate
  reconciliation anomalies)
- guard/usher collusion visibility (per-gate/staff anomaly breakdown)
- fake vendor invoices (duplicate-invoice guard, KYB gate, SoD, payee
  account-change hold, payment only via rail attestation)
"""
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
    return Database(database_url=clone_migrated("events"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme-events", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def make_event(client, capacity=100):
    r = client.post("/v1/events", headers=H(),
                    json={"name": "Lagos Concert", "capacity": capacity})
    assert r.status_code == 200, r.text
    return r.json()["event_id"]


def make_sold_ticket(client, event_id, owner="kyc-user-1", key="mint-1"):
    m = client.post(f"/v1/events/{event_id}/tickets:mint", headers=H(),
                    json={"count": 1, "unit_price_kobo": 5_000_00,
                          "idempotency_key": key})
    assert m.status_code == 200, m.text
    tid = m.json()["ticket_ids"][0]
    s = client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                    json={"owner_kyc_id": owner,
                          "idempotency_key": f"sale-{key}"})
    assert s.status_code == 200, s.text
    return tid


def get_serial(db, ticket_id):
    return db.query_one("SELECT serial FROM ev_ticket_assets WHERE id = :id",
                        {"id": ticket_id})["serial"]


# ------------------------------------------------------------ security ---

class TestSecurity:
    def test_no_token_fail_closed(self, client):
        assert client.post("/v1/events", json={"name": "x", "capacity": 1}
                           ).status_code == 401

    def test_wrong_token(self, client):
        r = client.post("/v1/events", json={"name": "x", "capacity": 1},
                        headers={"X-Internal-Token": "nope"})
        assert r.status_code == 401

    def test_tenant_required(self, client):
        r = client.post("/v1/events", json={"name": "x", "capacity": 1},
                        headers={"X-Internal-Token": TOKEN})
        assert r.status_code == 400

    def test_cross_tenant_isolation(self, client, db):
        eid = make_event(client)
        r = client.post(f"/v1/events/{eid}/tickets:mint",
                        headers=H(tenant="other-tenant"),
                        json={"count": 1, "unit_price_kobo": 1,
                              "idempotency_key": "k1"})
        assert r.status_code == 404


# ------------------------------------------------------- ticket assets ---

class TestTicketAssets:
    def test_mint_idempotent(self, client):
        eid = make_event(client)
        body = {"count": 5, "unit_price_kobo": 100, "idempotency_key": "m1"}
        a = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                        json=body).json()
        b = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                        json=body).json()
        assert a["minted"] == 5 and not a["replayed"]
        assert b["minted"] == 0 and b["replayed"]
        assert set(a["ticket_ids"]) == set(b["ticket_ids"])

    def test_mint_capacity_enforced(self, client):
        eid = make_event(client, capacity=2)
        client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                    json={"count": 2, "unit_price_kobo": 1,
                          "idempotency_key": "m1"})
        r = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                        json={"count": 1, "unit_price_kobo": 1,
                              "idempotency_key": "m2"})
        assert r.status_code == 409

    def test_ticket_sells_once(self, client):
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        r = client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                        json={"owner_kyc_id": "someone-else",
                              "idempotency_key": "sale-2"})
        assert r.status_code == 409

    def test_sale_replay_returns_same(self, client):
        eid = make_event(client)
        m = client.post(f"/v1/events/{eid}/tickets:mint", headers=H(),
                        json={"count": 1, "unit_price_kobo": 1,
                              "idempotency_key": "m1"}).json()
        tid = m["ticket_ids"][0]
        a = client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                        json={"owner_kyc_id": "u1",
                              "idempotency_key": "s1"}).json()
        b = client.post(f"/v1/tickets/{tid}:sell", headers=H(),
                        json={"owner_kyc_id": "u1",
                              "idempotency_key": "s1"})
        assert a == {"ticket_id": tid, "state": "sold", "replayed": False}
        assert b.json() == {"ticket_id": tid, "state": "sold",
                            "replayed": True}


# ------------------------------------------------------- refund fraud ----

class TestRefundIntegrity:
    def test_refund_requires_nonattendance(self, client, db):
        """The Cardi B scenario: attended tickets are never refundable,
        and a held refund cannot be released once a gate scan exists."""
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        serial = get_serial(db, tid)
        # attendee scans in
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "gate-A",
                              "scans": [{"serial": serial,
                                         "client_scan_id": "cs-1"}]})
        assert r.json()["admitted"] == 1
        # refund request on an attended ticket fails immediately
        r = client.post(f"/v1/tickets/{tid}:refund", headers=H(),
                        json={"reason": "changed my mind"})
        assert r.status_code == 409

    def test_refund_blocked_by_late_scan(self, client, db):
        """Scan arrives (offline sync) AFTER refund request but BEFORE
        release: release must fail."""
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        serial = get_serial(db, tid)
        r = client.post(f"/v1/tickets/{tid}:refund", headers=H(),
                        json={"reason": "refund"})
        rid = r.json()["refund_id"]
        # offline gate syncs late
        client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                    json={"gate_id": "gate-B",
                          "scans": [{"serial": serial,
                                     "client_scan_id": "cs-late"}]})
        r = client.post(f"/v1/refunds/{rid}:decide", headers=H(staff="mgr"),
                        json={"approve": True})
        assert r.status_code == 409

    def test_clean_refund_releases(self, client, db):
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        r = client.post(f"/v1/tickets/{tid}:refund", headers=H(),
                        json={"reason": "event moved"})
        rid = r.json()["refund_id"]
        assert r.json()["state"] == "held"
        r = client.post(f"/v1/refunds/{rid}:decide", headers=H(staff="mgr"),
                        json={"approve": True})
        assert r.json()["state"] == "released"
        state = db.query_one(
            "SELECT state FROM ev_ticket_assets WHERE id = :id",
            {"id": tid})["state"]
        assert state == "refunded"

    def test_one_refund_per_ticket_ever(self, client):
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        client.post(f"/v1/tickets/{tid}:refund", headers=H(), json={})
        # ticket is now refund_held — a second request conflicts
        r = client.post(f"/v1/tickets/{tid}:refund", headers=H(), json={})
        assert r.status_code == 409

    def test_refund_sod(self, client):
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        rid = client.post(f"/v1/tickets/{tid}:refund", headers=H(),
                          json={}).json()["refund_id"]
        r = client.post(f"/v1/refunds/{rid}:decide",
                        headers=H(staff="staff-1"),  # same as requester
                        json={"approve": True})
        assert r.status_code == 403


# ------------------------------------------------- gate reconciliation ---

class TestGateReconciliation:
    def test_admission_without_sale(self, client, db):
        """Wristband resale: a gate scan for a serial that was never sold."""
        eid = make_event(client)
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "gate-A",
                              "scans": [{"serial": "smuggled-serial",
                                         "client_scan_id": "cs-x"}]})
        body = r.json()
        assert body["admitted"] == 0 and body["anomaly_count"] == 1
        assert body["anomalies"][0]["type"] == "admission_without_sale"

    def test_double_scan_flagged(self, client, db):
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        serial = get_serial(db, tid)
        batch = {"gate_id": "gate-A",
                 "scans": [{"serial": serial, "client_scan_id": "cs-1"},
                           {"serial": serial, "client_scan_id": "cs-2"}]}
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json=batch)
        body = r.json()
        assert body["admitted"] == 1
        assert any(a["type"] == "double_scan" for a in body["anomalies"])

    def test_offline_retry_deduped(self, client, db):
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        serial = get_serial(db, tid)
        batch = {"gate_id": "gate-A",
                 "scans": [{"serial": serial, "client_scan_id": "cs-1"}]}
        client.post(f"/v1/events/{eid}/gate:scan", headers=H(), json=batch)
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json=batch)  # offline retry of the same batch
        assert r.json()["duplicates"] == 1 and r.json()["recorded"] == 0

    def test_scan_on_voided_flagged(self, client, db):
        eid = make_event(client)
        tid = make_sold_ticket(client, eid)
        client.post(f"/v1/tickets/{tid}:void", headers=H(), json={})
        serial = get_serial(db, tid)
        r = client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "gate-C",
                              "scans": [{"serial": serial,
                                         "client_scan_id": "cs-v"}]})
        assert r.json()["anomalies"][0]["type"] == "scan_on_voided"

    def test_reconciliation_breakdown(self, client, db):
        """Per-gate/staff breakdown — a colluding gate stands out."""
        eid = make_event(client)
        for i in range(3):
            client.post(f"/v1/events/{eid}/gate:scan", headers=H(),
                        json={"gate_id": "gate-rogue",
                              "scans": [{"serial": f"ghost-{i}",
                                         "client_scan_id": f"g-{i}"}]})
        r = client.get(f"/v1/events/{eid}/reconciliation", headers=H())
        body = r.json()
        assert body["total_scans"] == 3
        rogue = [g for g in body["per_gate_anomalies"]
                 if g["gate_id"] == "gate-rogue"]
        assert rogue and rogue[0]["n"] == 3


# ----------------------------------------------- vendor payment integrity ---

def submit(client, **over):
    body = {"vendor_id": "vendor-1", "vendor_kyb_status": "verified",
            "invoice_ref": "INV-001", "amount_kobo": 300_000_00,
            "payee_account": "acct-hash-1", "idempotency_key": "pk-1"}
    body.update(over)
    return client.post("/v1/payables", headers=H(), json=body)


class TestVendorIntegrity:
    def test_duplicate_invoice_blocked(self, client):
        assert submit(client).status_code == 200
        r = submit(client, idempotency_key="pk-2")
        assert r.status_code == 409 and "duplicate invoice" in r.text

    def test_kyb_gate(self, client):
        r = submit(client, vendor_kyb_status="pending")
        pid = r.json()["payable_id"]
        r = client.post(f"/v1/payables/{pid}:approve",
                        headers=H(staff="approver"))
        assert r.status_code == 409 and "KYB" in r.text

    def test_sod_submitter_cannot_approve(self, client):
        pid = submit(client).json()["payable_id"]
        r = client.post(f"/v1/payables/{pid}:approve",
                        headers=H(staff="staff-1"))  # same as submitter
        assert r.status_code == 403

    def test_recent_payee_change_holds(self, client):
        from datetime import datetime, timezone
        recent = datetime.now(timezone.utc).isoformat()
        r = submit(client, payee_changed_at=recent)
        pid = r.json()["payable_id"]
        r = client.post(f"/v1/payables/{pid}:approve",
                        headers=H(staff="approver"))
        assert r.json()["state"] == "on_hold"
        assert "payee account changed" in r.json()["hold_reason"]

    def test_payment_only_via_attestation(self, client):
        """The fake-invoice scenario: there is NO 'mark as paid' endpoint;
        only a rail attestation settles a payable."""
        pid = submit(client).json()["payable_id"]
        client.post(f"/v1/payables/{pid}:approve", headers=H(staff="approver"))
        r = client.post(f"/v1/payables/{pid}:attest", headers=H(),
                        json={"rail": "nip", "rail_ref": "NIP-123",
                              "settled_at": "2026-12-30T10:00:00+00:00",
                              "attested_by": "webhook:nip"})
        assert r.json()["payable_state"] == "paid"

    def test_attestation_replay_safe(self, client):
        pid = submit(client).json()["payable_id"]
        client.post(f"/v1/payables/{pid}:approve", headers=H(staff="approver"))
        a = client.post(f"/v1/payables/{pid}:attest", headers=H(),
                        json={"rail": "nip", "rail_ref": "NIP-1",
                              "settled_at": "2026-12-30T10:00:00+00:00",
                              "attested_by": "webhook:nip"})
        b = client.post(f"/v1/payables/{pid}:attest", headers=H(),
                        json={"rail": "nip", "rail_ref": "NIP-1",
                              "settled_at": "2026-12-30T10:00:00+00:00",
                              "attested_by": "webhook:nip"})
        assert not a.json()["replayed"] and b.json()["replayed"]

    def test_attestation_reuse_across_payables_blocked(self, client):
        p1 = submit(client).json()["payable_id"]
        p2 = submit(client, invoice_ref="INV-002",
                    idempotency_key="pk-2").json()["payable_id"]
        for pid in (p1, p2):
            client.post(f"/v1/payables/{pid}:approve",
                        headers=H(staff="approver"))
        client.post(f"/v1/payables/{p1}:attest", headers=H(),
                    json={"rail": "nip", "rail_ref": "NIP-9",
                          "settled_at": "2026-12-30T10:00:00+00:00",
                          "attested_by": "webhook:nip"})
        r = client.post(f"/v1/payables/{p2}:attest", headers=H(),
                        json={"rail": "nip", "rail_ref": "NIP-9",
                              "settled_at": "2026-12-30T10:00:00+00:00",
                              "attested_by": "webhook:nip"})
        assert r.status_code == 409 and "replay" in r.text

    def test_unapproved_payable_cannot_be_attested(self, client):
        pid = submit(client).json()["payable_id"]
        r = client.post(f"/v1/payables/{pid}:attest", headers=H(),
                        json={"rail": "nip", "rail_ref": "NIP-5",
                              "settled_at": "2026-12-30T10:00:00+00:00",
                              "attested_by": "webhook:nip"})
        assert r.status_code == 409
