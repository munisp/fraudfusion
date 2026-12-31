"""Round 41 tests: payroll registry, operator/policy verification,
procurement integrity, title & collateral registry, aid distribution,
credential verification."""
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
    return Database(database_url=clone_migrated("events41"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _person(client, ref, nin, name):
    return client.post("/v1/payroll/persons", headers=H(), json={
        "person_ref": ref, "identity_raw": nin, "full_name": name}).json()


def _employ(client, person_id, agency, acct, kobo=50000000):
    return client.post("/v1/payroll/employments", headers=H(), json={
        "person_id": person_id, "agency": agency, "role": "clerk",
        "salary_account_raw": acct, "monthly_kobo": kobo})


class TestPayrollRegistry:
    def test_identity_dedup(self, client):
        a = _person(client, "P1", "NIN-001", "Ada Obi")
        b = _person(client, "P2", "nin-001 ", "A. Obi")  # same identity
        assert a["duplicate_identity"] is False
        assert b["duplicate_identity"] is True
        assert b["person_id"] == a["person_id"]

    def test_one_person_one_active_salary_across_agencies(self, client):
        p = _person(client, "P1", "NIN-010", "Bala Musa")
        assert _employ(client, p["person_id"], "ministry-works", "ACC-1").status_code == 200
        r = _employ(client, p["person_id"], "ministry-health", "ACC-2")
        assert r.status_code == 409
        assert "multiple-salary" in r.json()["detail"]

    def test_one_salary_account_one_person(self, client):
        a = _person(client, "P1", "NIN-020", "Chika Eze")
        b = _person(client, "P2", "NIN-021", "Danladi Yusuf")
        assert _employ(client, a["person_id"], "agency-a", "ACC-9").status_code == 200
        r = _employ(client, b["person_id"], "agency-b", "ACC-9")
        assert r.status_code == 409
        assert "shared-account" in r.json()["detail"]

    def test_deceased_person_employment_terminated_atomically(self, client):
        p = _person(client, "P1", "NIN-030", "Late Officer")
        e = _employ(client, p["person_id"], "agency-a", "ACC-30").json()
        r = client.post(f"/v1/payroll/persons/{p['person_id']}:status",
                        headers=H(), json={"status": "deceased"})
        assert r.status_code == 200
        # cannot re-employ a deceased person
        assert _employ(client, p["person_id"], "agency-x", "ACC-31").status_code == 409
        # and a new run has no payable line for them
        run = client.post("/v1/payroll/runs", headers=H(), json={
            "period": "2026-12", "idempotency_key": "run-dec"}).json()
        assert run["lines"] == 0
        assert e["employment_id"]

    def test_run_idempotent_and_unique_per_period(self, client):
        _employ(client, _person(client, "P1", "NIN-040", "Ekaette").get(
            "person_id"), "agency-a", "ACC-40")
        r1 = client.post("/v1/payroll/runs", headers=H(), json={
            "period": "2026-11", "idempotency_key": "k1"}).json()
        r2 = client.post("/v1/payroll/runs", headers=H(), json={
            "period": "2026-11", "idempotency_key": "k1"}).json()
        assert r2["replayed"] is True and r2["run_id"] == r1["run_id"]
        # same period, different key -> unique-period violation surfaces
        r3 = client.post("/v1/payroll/runs", headers=H(), json={
            "period": "2026-11", "idempotency_key": "k2"})
        assert r3.status_code in (409, 500)

    def test_pay_run_blocks_and_pays_exactly_once(self, client):
        p = _person(client, "P1", "NIN-050", "Funmi Ade")
        _employ(client, p["person_id"], "agency-a", "ACC-50")
        run = client.post("/v1/payroll/runs", headers=H(), json={
            "period": "2026-10", "idempotency_key": "run-oct"}).json()
        pay1 = client.post(f"/v1/payroll/runs/{run['run_id']}:pay",
                           headers=H()).json()
        assert pay1["paid"] == 1 and pay1["paid_kobo"] == 50000000
        pay2 = client.post(f"/v1/payroll/runs/{run['run_id']}:pay",
                           headers=H()).json()
        assert pay2["replayed"] is True  # nobody paid twice

    def test_ghost_report_is_continuous(self, client):
        p = _person(client, "P1", "NIN-060", "Ghost Worker")
        _employ(client, p["person_id"], "agency-a", "ACC-60")
        # sneak the person to deceased via direct status, then re-check
        client.post(f"/v1/payroll/persons/{p['person_id']}:status",
                    headers=H(), json={"status": "deceased"})
        rep = client.get("/v1/payroll/ghost-report", headers=H()).json()
        assert rep["ghost_count"] == 0  # auto-terminated = clean


class TestOperatorPolicyRegistry:
    def _operator(self, client, lic="NAICOM-001"):
        return client.post("/v1/registry/operators", headers=H(), json={
            "operator_type": "insurer", "name": "SafeHands Insurance",
            "license_ref": lic}).json()

    def test_policy_lifecycle_and_verify(self, client):
        op = self._operator(client)
        pol = client.post("/v1/registry/policies", headers=H(), json={
            "operator_id": op["operator_id"], "policy_code": "POL-100",
            "holder_name": "Lagos Traders Ltd"}).json()
        assert pol["status"] == "active"
        v = client.post("/v1/registry/policies:verify", headers=H(),
                        json={"policy_code": "POL-100"}).json()
        assert v["verdict"] == "valid" and v["operator"] == "SafeHands Insurance"

    def test_unregistered_policy_verdict(self, client):
        v = client.post("/v1/registry/policies:verify", headers=H(),
                        json={"policy_code": "FAKE-999"}).json()
        assert v["verdict"] == "not_registered"

    def test_revoked_operator_lapses_book_and_blocks_new(self, client):
        op = self._operator(client)
        client.post("/v1/registry/policies", headers=H(), json={
            "operator_id": op["operator_id"], "policy_code": "POL-200",
            "holder_name": "X"})
        client.post(f"/v1/registry/operators/{op['operator_id']}:status",
                    headers=H(), json={"status": "revoked"})
        v = client.post("/v1/registry/policies:verify", headers=H(),
                        json={"policy_code": "POL-200"}).json()
        assert v["verdict"] == "invalid_operator"
        r = client.post("/v1/registry/policies", headers=H(), json={
            "operator_id": op["operator_id"], "policy_code": "POL-201",
            "holder_name": "Y"})
        assert r.status_code == 409

    def test_license_ref_unique_replays(self, client):
        a = self._operator(client)
        b = self._operator(client)
        assert b["replayed"] is True and b["operator_id"] == a["operator_id"]


class TestProcurement:
    def _setup(self, client):
        b1 = client.post("/v1/procurement/bidders", headers=H(), json={
            "name": "BuildWell Ltd", "beneficial_owners": "Alhaji K"}).json()
        b2 = client.post("/v1/procurement/bidders", headers=H(), json={
            "name": "ConstructAll Ltd",
            "beneficial_owners": "Mrs B"}).json()
        t = client.post("/v1/procurement/tenders", headers=H(), json={
            "ref": "TND-1", "title": "Road rehab",
            "budget_kobo": 100_000_000_00}).json()
        return b1["bidder_id"], b2["bidder_id"], t["tender_id"]

    def test_bid_guards(self, client):
        b1, b2, t = self._setup(client)
        ok = client.post(f"/v1/procurement/tenders/{t}/bids", headers=H(),
                         json={"bidder_id": b1, "amount_kobo": 90_000_000_00})
        assert ok.status_code == 200
        over = client.post(f"/v1/procurement/tenders/{t}/bids", headers=H(),
                           json={"bidder_id": b2,
                                 "amount_kobo": 120_000_000_00})
        assert over.status_code == 422  # over published budget
        dup = client.post(f"/v1/procurement/tenders/{t}/bids", headers=H(),
                          json={"bidder_id": b1, "amount_kobo": 80_000_000_00})
        assert dup.json()["replayed"] is True  # one bid per bidder

    def test_shared_owner_collusion_flagged_on_award(self, client):
        bx = client.post("/v1/procurement/bidders", headers=H(), json={
            "name": "Alpha Ltd", "beneficial_owners": "Mr Big"}).json()
        by = client.post("/v1/procurement/bidders", headers=H(), json={
            "name": "Beta Ltd",
            "beneficial_owners": "Mr Big"}).json()  # same owner!
        t = client.post("/v1/procurement/tenders", headers=H(), json={
            "ref": "TND-2", "title": "Drainage",
            "budget_kobo": 50_000_000_00}).json()
        client.post(f"/v1/procurement/tenders/{t['tender_id']}/bids",
                    headers=H(), json={"bidder_id": bx["bidder_id"],
                                       "amount_kobo": 40_000_000_00})
        bid2 = client.post(f"/v1/procurement/tenders/{t['tender_id']}/bids",
                           headers=H(), json={"bidder_id": by["bidder_id"],
                                              "amount_kobo": 39_800_000_00})
        award = client.post(
            f"/v1/procurement/tenders/{t['tender_id']}:award", headers=H(),
            json={"bid_id": bid2.json()["bid_id"]}).json()
        assert award["status"] == "awarded"
        assert "shared_beneficial_owner" in award["collusion_flags"]
        assert "mirrored_pricing" in award["collusion_flags"]
        assert award["requires_review"] is True

    def test_double_award_blocked(self, client):
        b1, b2, t = self._setup(client)
        bid = client.post(f"/v1/procurement/tenders/{t}/bids", headers=H(),
                          json={"bidder_id": b1,
                                "amount_kobo": 90_000_000_00}).json()
        a1 = client.post(f"/v1/procurement/tenders/{t}:award", headers=H(),
                         json={"bid_id": bid["bid_id"]})
        assert a1.status_code == 200
        a2 = client.post(f"/v1/procurement/tenders/{t}:award", headers=H(),
                         json={"bid_id": bid["bid_id"]})
        assert a2.status_code == 409

    def test_milestones_need_evidence_and_cannot_exceed_award(self, client):
        b1, _, t = self._setup(client)
        bid = client.post(f"/v1/procurement/tenders/{t}/bids", headers=H(),
                          json={"bidder_id": b1,
                                "amount_kobo": 90_000_000_00}).json()
        client.post(f"/v1/procurement/tenders/{t}:award", headers=H(),
                    json={"bid_id": bid["bid_id"]})
        m1 = client.post(f"/v1/procurement/tenders/{t}/milestones",
                         headers=H(), json={"seq": 1,
                                            "amount_kobo": 60_000_000_00}).json()
        too_much = client.post(f"/v1/procurement/tenders/{t}/milestones",
                               headers=H(), json={"seq": 2,
                                                  "amount_kobo": 40_000_000_00})
        assert too_much.status_code == 422  # would exceed award
        # release without evidence is impossible
        r = client.post(
            f"/v1/procurement/milestones/{m1['milestone_id']}:release",
            headers=H())
        assert r.status_code == 409
        client.post(
            f"/v1/procurement/milestones/{m1['milestone_id']}:evidence",
            headers=H(), json={"evidence_hash": "sha256-sitephotos-abc123"})
        r2 = client.post(
            f"/v1/procurement/milestones/{m1['milestone_id']}:release",
            headers=H())
        assert r2.status_code == 200


class TestTitlesCollateral:
    HASH = "sha256-registered-document-hash-0001"

    def _title(self, client, ref="C-of-O-1234"):
        return client.post("/v1/titles", headers=H(), json={
            "title_ref": ref, "parcel_ref": "LKJ-100", "owner_name": "Adaeze",
            "doc_hash": self.HASH}).json()

    def test_forged_document_detected(self, client):
        self._title(client)
        bad = client.post("/v1/titles:verify", headers=H(), json={
            "title_ref": "C-of-O-1234",
            "doc_hash": "sha256-fake-scan-9999999999"}).json()
        assert bad["verdict"] == "forged"
        good = client.post("/v1/titles:verify", headers=H(), json={
            "title_ref": "C-of-O-1234", "doc_hash": self.HASH}).json()
        assert good["verdict"] == "authentic"
        missing = client.post("/v1/titles:verify", headers=H(), json={
            "title_ref": "C-of-O-XXXX", "doc_hash": "whatever-hash-0000000"}).json()
        assert missing["verdict"] == "not_found"

    def test_double_pledge_blocked(self, client):
        t = self._title(client)
        p1 = client.post("/v1/collateral", headers=H(), json={
            "title_id": t["title_id"], "lender": "Bank A",
            "loan_ref": "LN-1", "doc_hash": self.HASH})
        assert p1.status_code == 200
        p2 = client.post("/v1/collateral", headers=H(), json={
            "title_id": t["title_id"], "lender": "Bank B",
            "loan_ref": "LN-2", "doc_hash": self.HASH})
        assert p2.status_code == 409
        assert "double-pledge" in p2.json()["detail"]
        # after release, a new pledge succeeds
        client.post(f"/v1/collateral/{p1.json()['collateral_id']}:release",
                    headers=H())
        p3 = client.post("/v1/collateral", headers=H(), json={
            "title_id": t["title_id"], "lender": "Bank B",
            "loan_ref": "LN-3", "doc_hash": self.HASH})
        assert p3.status_code == 200

    def test_pledge_requires_document_reverification(self, client):
        t = self._title(client)
        r = client.post("/v1/collateral", headers=H(), json={
            "title_id": t["title_id"], "lender": "Bank A",
            "loan_ref": "LN-9", "doc_hash": "sha256-tampered-0000000000"})
        assert r.status_code == 409
        assert "forged" in r.json()["detail"]


class TestAidDistribution:
    def _setup(self, client):
        b1 = client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": "NIN-A1", "full_name": "Beneficiary One",
            "program": "fertilizer-2026", "wallet_ref": "WALLET-B1"}).json()
        b2 = client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": "NIN-A2", "full_name": "Beneficiary Two",
            "program": "fertilizer-2026", "wallet_ref": "WALLET-B2"}).json()
        d = client.post("/v1/aid/distributions", headers=H(), json={
            "program": "fertilizer-2026", "idempotency_key": "dist-1"}).json()
        return b1["beneficiary_id"], b2["beneficiary_id"], d["distribution_id"]

    def test_beneficiary_dedup(self, client):
        a = client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": "NIN-DUP", "full_name": "Same Person",
            "program": "cash-transfer", "wallet_ref": "W1"}).json()
        b = client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": " nin-dup", "full_name": "Same Person Again",
            "program": "cash-transfer", "wallet_ref": "W2"}).json()
        assert b["duplicate_identity"] is True

    def test_staff_held_wallet_blocked(self, client):
        b1, _, d = self._setup(client)
        r = client.post(f"/v1/aid/distributions/{d}:pay", headers=H(), json={
            "beneficiary_id": b1, "amount_kobo": 50000,
            "destination_wallet": "STAFF-WALLET-9"})
        assert r.status_code == 409
        assert "staff-held-wallet" in r.json()["detail"]
        ok = client.post(f"/v1/aid/distributions/{d}:pay", headers=H(),
                         json={"beneficiary_id": b1, "amount_kobo": 50000,
                               "destination_wallet": "WALLET-B1"})
        assert ok.status_code == 200
        dup = client.post(f"/v1/aid/distributions/{d}:pay", headers=H(),
                          json={"beneficiary_id": b1, "amount_kobo": 50000,
                                "destination_wallet": "WALLET-B1"})
        assert dup.json()["replayed"] is True  # never paid twice

    def test_wrong_program_blocked_and_reconcile(self, client):
        b1, b2, d = self._setup(client)
        other = client.post("/v1/aid/beneficiaries", headers=H(), json={
            "identity_raw": "NIN-OTHER", "full_name": "Outsider",
            "program": "cash-transfer", "wallet_ref": "W-OUT"}).json()
        r = client.post(f"/v1/aid/distributions/{d}:pay", headers=H(), json={
            "beneficiary_id": other["beneficiary_id"], "amount_kobo": 100,
            "destination_wallet": "W-OUT"})
        assert r.status_code == 409
        client.post(f"/v1/aid/distributions/{d}:pay", headers=H(), json={
            "beneficiary_id": b1, "amount_kobo": 50000,
            "destination_wallet": "WALLET-B1"})
        rec = client.post(f"/v1/aid/distributions/{d}:reconcile",
                          headers=H()).json()
        assert rec["expected_beneficiaries"] == 2
        assert rec["paid_lines"] == 1
        assert rec["unpaid_beneficiaries"] == 1


class TestCredentials:
    def _institution(self, client, code="UNILAG"):
        return client.post("/v1/credentials/institutions", headers=H(),
                           json={"name": "University of Lagos",
                                 "code": code}).json()

    def test_issue_and_verify(self, client):
        inst = self._institution(client)
        c = client.post("/v1/credentials", headers=H(), json={
            "institution_id": inst["institution_id"],
            "credential_ref": "BSC-2019-0001",
            "holder_identity_raw": "NIN-GRAD-1", "title": "B.Sc. Economics",
            "year": 2019}).json()
        assert c["status"] == "issued" and c["signature_hash"]
        v = client.post("/v1/credentials:verify", headers=H(),
                        json={"credential_ref": "BSC-2019-0001"}).json()
        assert v["verdict"] == "valid"
        assert v["institution"] == "University of Lagos"

    def test_fake_credential_not_found(self, client):
        v = client.post("/v1/credentials:verify", headers=H(),
                        json={"credential_ref": "MILL-2020-9999"}).json()
        assert v["verdict"] == "not_found"

    def test_revoked_institution_invalidates_all(self, client):
        inst = self._institution(client, code="DEGREEMILL")
        client.post("/v1/credentials", headers=H(), json={
            "institution_id": inst["institution_id"],
            "credential_ref": "DM-1", "holder_identity_raw": "NIN-G2",
            "title": "B.Sc. Fake", "year": 2021})
        client.post(
            f"/v1/credentials/institutions/{inst['institution_id']}:status",
            headers=H(), json={"status": "revoked"})
        v = client.post("/v1/credentials:verify", headers=H(),
                        json={"credential_ref": "DM-1"}).json()
        assert v["verdict"] == "invalid_issuer"
        # and a revoked institution cannot issue new credentials
        r = client.post("/v1/credentials", headers=H(), json={
            "institution_id": inst["institution_id"],
            "credential_ref": "DM-2", "holder_identity_raw": "NIN-G3",
            "title": "MBA", "year": 2023})
        assert r.status_code == 409
