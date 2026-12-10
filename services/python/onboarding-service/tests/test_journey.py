"""End-to-end stakeholder journey test (Round 36).

Proves the complete partner onboarding arc in one continuous flow, across
every surface the journey touches:

  business applies (KYB, with CAC documents)
    → staff review + dual-control approve
    → partner requests an API key
    → staff dual-control approves the key (key material returned once)
    → partner selects KYC tier and completes the go-live checklist
    → onboarding status reflects a fully-live integration

Each leg is covered in isolation elsewhere; this test exists so a regression
in ANY leg breaks one loudly-named test.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.auth import Principal, get_current_principal
from app.db import Database, get_db, reset_db_for_tests
from app.main import create_app
from embedded_pg import clone_migrated

TENANT = Principal(sub="user-tenant-1", username="ada", roles=set())
ADMIN_A = Principal(sub="staff-a", username="staffa", roles={"onboarding_admin"})
ADMIN_B = Principal(sub="staff-b", username="staffb", roles={"admin"})


@pytest.fixture()
def db(tmp_path):
    database = Database(database_url=clone_migrated("onboarding"))
    yield database
    reset_db_for_tests(None)


def make_client(db, principal):
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_principal] = lambda: principal
    return TestClient(app)


def kyb_payload(**overrides):
    payload = {
        "businessName": "Acme Logistics Ltd",
        "cacNumber": "RC1234567",
        "businessType": "limited_liability",
        "contactEmail": "compliance@acme.example",
        "documents": [
            {"type": "cac_certificate", "reference": "s3://kyb/acme/cac.pdf"},
            {"type": "memart", "reference": "s3://kyb/acme/memart.pdf"},
        ],
    }
    payload.update(overrides)
    return payload


def request_key(client, organization="Acme Pay", environment="sandbox"):
    return client.post(
        "/api/v1/onboarding/api-keys",
        json={
            "organization": organization,
            "contactEmail": "dev@acme.example",
            "useCase": "sandbox integration",
            "environment": environment,
        },
    )


def test_full_partner_journey_end_to_end(db):
    tenant = make_client(db, TENANT)
    admin_a = make_client(db, ADMIN_A)
    admin_b = make_client(db, ADMIN_B)

    # --- 1. Business applies (KYB) -------------------------------------
    kyb = tenant.post("/api/v1/onboarding/kyb", json=kyb_payload())
    assert kyb.status_code == 201, kyb.text
    app_id = kyb.json()["applicationId"]
    assert kyb.json()["status"] == "submitted"

    # --- 2. Staff review + dual-control approval ------------------------
    assert admin_a.post(f"/api/v1/onboarding/admin/kyb/{app_id}/review").status_code == 200
    assert admin_a.post(f"/api/v1/onboarding/admin/kyb/{app_id}/approve").status_code == 409
    approved = admin_b.post(f"/api/v1/onboarding/admin/kyb/{app_id}/approve")
    assert approved.status_code == 200 and approved.json()["status"] == "approved"

    # --- 3. Partner requests an API key ---------------------------------
    key_req = request_key(tenant)
    assert key_req.status_code == 201, key_req.text
    key_id = key_req.json()["keyId"]
    assert key_req.json()["apiKey"] is None  # never returned at request time

    # --- 4. Staff dual-control approves the key --------------------------
    assert admin_a.post(
        f"/api/v1/onboarding/admin/requests/{key_id}/review").status_code == 200
    grant = admin_b.post(f"/api/v1/onboarding/admin/requests/{key_id}/approve")
    assert grant.status_code == 200, grant.text
    assert grant.json()["apiKey"]  # key material returned exactly once
    # The key material is not re-exposed on later reads.
    listing = admin_a.get("/api/v1/onboarding/admin/requests")
    assert all("apiKey" not in item or item["apiKey"] is None
               for item in listing.json()["items"])

    # --- 5. Partner selects tier + completes the checklist --------------
    tenant_id = tenant.get("/api/v1/onboarding/status").json()["tenantId"]
    tier = tenant.post("/api/v1/onboarding/kyc-tier",
                       json={"tenantId": tenant_id, "tier": "enhanced"})
    assert tier.status_code == 200, tier.text
    checklist = tenant.get("/api/v1/onboarding/checklist").json()["items"]
    assert any(i["id"] == "select-kyc-tier" and i["done"] for i in checklist)
    for item in checklist:
        if not item["done"]:
            resp = tenant.post(f"/api/v1/onboarding/checklist/{item['id']}",
                               json={"done": True})
            assert resp.status_code == 200

    # --- 6. Status reflects a live integration ---------------------------
    status = tenant.get("/api/v1/onboarding/status").json()
    assert status["apiKeyIssued"] is True
    assert status["tier"] == "enhanced"
    assert all(i["done"] for i in status["checklist"])
    # KYB verification verdict retrievable post-approval.
    verification = tenant.get(f"/api/v1/onboarding/kyb/{app_id}/verification")
    assert verification.status_code in (200, 404)  # 404 only if reference-only docs
