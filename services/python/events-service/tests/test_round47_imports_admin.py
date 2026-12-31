"""Round 47 tests: bulk CSV importers and the ops console."""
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
    return Database(database_url=clone_migrated("events47"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


class TestPersonImport:
    def test_import_persons_and_dedup(self, client):
        csv_text = ("person_ref,identity_raw,full_name\n"
                    "E1,NIN-1,Ada Obi\n"
                    "E2,NIN-2,Bala Musa\n"
                    "E3,nin-1,Ada Duplicate\n")
        r = client.post("/v1/imports/persons", headers=H(), json={
            "csv": csv_text, "idempotency_key": "batch-1"}).json()
        assert r["rows"] == 3
        assert r["imported"] == 2
        assert r["skipped_duplicate"] == 1

    def test_replay_returns_stored_summary(self, client):
        csv_text = "person_ref,identity_raw,full_name\nE1,NIN-9,Solo\n"
        a = client.post("/v1/imports/persons", headers=H(), json={
            "csv": csv_text, "idempotency_key": "batch-2"}).json()
        b = client.post("/v1/imports/persons", headers=H(), json={
            "csv": csv_text, "idempotency_key": "batch-2"}).json()
        assert b["replayed"] is True
        assert b["imported"] == a["imported"] == 1

    def test_missing_columns_422(self, client):
        r = client.post("/v1/imports/persons", headers=H(), json={
            "csv": "name,age\nAda,30\n", "idempotency_key": "batch-3"})
        assert r.status_code == 422


class TestEmploymentImport:
    def test_employment_invariants_hold_under_bulk(self, client):
        client.post("/v1/imports/persons", headers=H(), json={
            "csv": "person_ref,identity_raw,full_name\n"
                   "E1,NIN-A,Person A\nE2,NIN-B,Person B\n",
            "idempotency_key": "bp-1"})
        r = client.post("/v1/imports/employments", headers=H(), json={
            "csv": "identity_raw,agency,role,salary_account_raw,monthly_kobo\n"
                   "NIN-A,works,clerk,ACC-1,100\n"
                   "NIN-A,health,clerk,ACC-2,200\n"     # second salary
                   "NIN-B,works,clerk,ACC-1,300\n"     # shared account
                   "NIN-C,works,clerk,ACC-9,400\n",    # unknown person
            "idempotency_key": "be-1"}).json()
        assert r["imported"] == 1
        assert r["rejected"] == 3
        reasons = " ".join(i["detail"] for i in r["issues"])
        assert "multiple-salary" in reasons
        assert "shared-account" in reasons
        assert "not registered" in reasons


class TestBeneficiaryAndFlowImport:
    def test_beneficiaries_dedup(self, client):
        r = client.post("/v1/imports/beneficiaries", headers=H(), json={
            "csv": "identity_raw,full_name,program,wallet_ref\n"
                   "NIN-X,Person X,prog,W-X\nNIN-X,Person X2,prog,W-X2\n",
            "idempotency_key": "bb-1"}).json()
        assert r["imported"] == 1 and r["skipped_duplicate"] == 1

    def test_scheme_flows_import_and_assess(self, client):
        client.post("/v1/schemes", headers=H(), json={
            "name": "ImportPonzi", "promised_return_pct": 60.0})
        flows = ["scheme_name,investor_ref,kind,amount_kobo"]
        for i in range(10):
            flows.append(f"ImportPonzi,inv-{i},deposit,1000000")
        for i in range(9):
            flows.append(f"ImportPonzi,inv-{i},payout,1050000")
        r = client.post("/v1/imports/scheme_flows", headers=H(), json={
            "csv": "\n".join(flows), "idempotency_key": "bf-1"}).json()
        assert r["imported"] == 19
        sid = client.post("/v1/schemes", headers=H(),
                          json={"name": "ImportPonzi"}).json()["scheme_id"]
        a = client.post(f"/v1/schemes/{sid}:assess", headers=H()).json()
        assert "payout_from_deposits" in a["signals"]

    def test_unknown_scheme_rows_rejected(self, client):
        r = client.post("/v1/imports/scheme_flows", headers=H(), json={
            "csv": "scheme_name,investor_ref,kind,amount_kobo\n"
                   "NoSuchScheme,inv-1,deposit,100\n",
            "idempotency_key": "bf-2"}).json()
        assert r["rejected"] == 1
        assert "not registered" in r["issues"][0]["detail"]


class TestOpsConsole:
    def test_console_served(self, client):
        r = client.get("/admin")
        assert r.status_code == 200
        assert "Ops Console" in r.text
        assert "network:sweep" in r.text

    def test_import_batches_leave_audit_record(self, client, db):
        client.post("/v1/imports/persons", headers=H(), json={
            "csv": "person_ref,identity_raw,full_name\nE1,NIN-Z,Zed\n",
            "idempotency_key": "audit-1"})
        row = db.query_one(
            "SELECT kind, status FROM iv_network_alerts"
            " WHERE kind = 'import_batch' AND tenant_id = 'acme'")
        assert row and row["status"] == "resolved"
