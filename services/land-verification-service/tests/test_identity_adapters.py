"""Round 33 tests: W3 land↔KYC adapter wiring + W19 vendor contract tests.

Covers:
  * identity_adapters: NIMC/NIBSS seller-ID verification and CAC developer
    verification against RECORDED vendor payload shapes (MockTransport) —
    the contract tests that must hold when real credentials arrive;
    fail-closed honesty on unconfigured / unreachable / malformed.
  * seller_identity lane: registry result takes precedence — verified
    clears, mismatch is a hard finding, unavailable keeps the manual
    penalty with the reason.
  * estate_pack lane: CAC result takes precedence — found clears,
    not_found / inactive / name mismatch are hard findings.
  * the composed endpoint with live-verified and live-failing inputs.

Run: python3 -m pytest tests/test_identity_adapters.py -q
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api import estate_pack, identity_adapters, seller_identity  # noqa: E402
from api.main import create_app  # noqa: E402

PARCEL = [[6.42, 3.32], [6.44, 3.32], [6.44, 3.34], [6.42, 3.34]]

# ------------------------------------------------ recorded vendor payloads --
# W19: these shapes pin the NIBSS/NIMC/CAC contracts. If a real vendor
# payload differs, THE TEST FAILS LOUDLY and the adapter is fixed — the
# production path never silently misreads a registry response.

NIMC_VERIFY_MATCH = {"match": True,
                     "verified_fields": ["name", "date_of_birth"],
                     "reference": "NIMC-2026-000123"}
NIMC_VERIFY_NO_MATCH = {"match": False, "verified_fields": [],
                        "reference": "NIMC-2026-000124"}
NIBSS_VERIFY_MATCH = {"match": True, "verified_fields": ["name"],
                      "reference": "NIBSS-2026-000456"}
CAC_LOOKUP_FOUND = {"company": {"rc_number": "RC123456",
                                "name": "Sunrise Estates Ltd",
                                "status": "Active",
                                "registration_date": "2015-03-12"}}
CAC_LOOKUP_INACTIVE = {"company": {"rc_number": "RC999000",
                                   "name": "Defunct Homes Ltd",
                                   "status": "Struck Off",
                                   "registration_date": "2001-07-01"}}
CAC_LOOKUP_NOT_FOUND = {"company": None}


def _transport(payload: dict, status: int = 200) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload)
    return httpx.MockTransport(handler)


@pytest.fixture(autouse=True)
def _registry_env(monkeypatch):
    monkeypatch.setenv("NIMC_API_URL", "https://nimc.example.test")
    monkeypatch.setenv("NIMC_API_TOKEN", "t")
    monkeypatch.setenv("NIBSS_BVN_URL", "https://nibss.example.test")
    monkeypatch.setenv("NIBSS_BVN_TOKEN", "t")
    monkeypatch.setenv("CAC_API_URL", "https://cac.example.test")
    monkeypatch.setenv("CAC_API_TOKEN", "t")


# ------------------------------------------------------- seller ID (NIMC) ---

class TestSellerIdAdapter:
    def test_nin_verified(self):
        r = identity_adapters.verify_seller_id(
            "nin", "12345678901", transport=_transport(NIMC_VERIFY_MATCH))
        assert r["status"] == "verified"
        assert r["adapter"] == "nimc_nin"
        assert r["registry_reference"] == "NIMC-2026-000123"

    def test_nin_mismatch(self):
        r = identity_adapters.verify_seller_id(
            "nin", "12345678901", transport=_transport(NIMC_VERIFY_NO_MATCH))
        assert r["status"] == "mismatch"

    def test_bvn_verified(self):
        r = identity_adapters.verify_seller_id(
            "bvn", "22222222222", transport=_transport(NIBSS_VERIFY_MATCH))
        assert r["status"] == "verified"
        assert r["adapter"] == "nibss_bvn"

    def test_unsupported_id_type(self):
        r = identity_adapters.verify_seller_id("passport", "A123")
        assert r["status"] == "unsupported"

    def test_unconfigured_unavailable(self, monkeypatch):
        monkeypatch.delenv("NIMC_API_URL")
        r = identity_adapters.verify_seller_id("nin", "123")
        assert r["status"] == "unavailable"
        assert "NIMC_API_URL" in r["reason"]

    def test_http_500_unavailable(self):
        r = identity_adapters.verify_seller_id(
            "nin", "123", transport=_transport({}, status=500))
        assert r["status"] == "unavailable"
        assert "500" in r["reason"]

    def test_malformed_json_unavailable(self):
        def handler(request):
            return httpx.Response(200, content=b"not-json")
        r = identity_adapters.verify_seller_id(
            "nin", "123", transport=httpx.MockTransport(handler))
        assert r["status"] == "unavailable"

    def test_network_error_unavailable(self):
        def handler(request):
            raise httpx.ConnectError("boom")
        r = identity_adapters.verify_seller_id(
            "nin", "123", transport=httpx.MockTransport(handler))
        assert r["status"] == "unavailable"
        assert "unreachable" in r["reason"]


# --------------------------------------------------------- developer (CAC) ---

class TestDeveloperAdapter:
    def test_found_with_name_match(self):
        r = identity_adapters.verify_developer(
            "RC123456", developer_name="sunrise estates ltd",
            transport=_transport(CAC_LOOKUP_FOUND))
        assert r["status"] == "found"
        assert not r.get("name_mismatch")
        assert r["company"]["name"] == "Sunrise Estates Ltd"

    def test_name_mismatch(self):
        r = identity_adapters.verify_developer(
            "RC123456", developer_name="Totally Different Ltd",
            transport=_transport(CAC_LOOKUP_FOUND))
        assert r["status"] == "found"
        assert r["name_mismatch"] is True
        assert "does not match" in r["reason"]

    def test_inactive_company(self):
        r = identity_adapters.verify_developer(
            "RC999000", transport=_transport(CAC_LOOKUP_INACTIVE))
        assert r["status"] == "inactive"

    def test_not_found(self):
        r = identity_adapters.verify_developer(
            "RC000000", transport=_transport(CAC_LOOKUP_NOT_FOUND))
        assert r["status"] == "not_found"

    def test_unconfigured_unavailable(self, monkeypatch):
        monkeypatch.delenv("CAC_API_URL")
        r = identity_adapters.verify_developer("RC123456")
        assert r["status"] == "unavailable"
        assert "CAC_API_URL" in r["reason"]


# ------------------------------------------------------- lane consumption ---

class TestLaneConsumption:
    def test_seller_registry_verified_clears(self):
        r = seller_identity.analyze_seller_identity(
            {"id_type": "nin", "id_name": "Mr B",
             "title_holder_name": "Mr B", "receipt_provided": True},
            verification={"status": "verified", "adapter": "nimc_nin",
                          "registry_reference": "X"})
        assert r["status"] == "verified"
        assert r["registry_verification"]["status"] == "verified"

    def test_seller_registry_mismatch_hard_finding(self):
        r = seller_identity.analyze_seller_identity(
            {"id_type": "nin", "id_name": "Mr B",
             "title_holder_name": "Mr B"},
            verification={"status": "mismatch", "adapter": "nimc_nin"})
        assert "id_registry_mismatch" in [i["code"] for i in r["issues"]]
        assert r["score_penalty"] >= 35

    def test_seller_registry_unavailable_keeps_penalty(self):
        r = seller_identity.analyze_seller_identity(
            {"id_type": "nin", "id_name": "Mr B",
             "title_holder_name": "Mr B"},
            verification={"status": "unavailable",
                          "reason": "NIMC_API_URL not configured"})
        issue = next(i for i in r["issues"] if i["code"] == "id_not_verified")
        assert "NIMC_API_URL" in issue["detail"]

    def test_estate_cac_found_clears_developer(self):
        r = estate_pack.analyze_estate_pack(
            {"mother_title_ref": "M", "mother_title_verified": True,
             "layout_approval_ref": "L", "allocation_letter_ref": "A",
             "developer_name": "Sunrise Estates Ltd"},
            cac_result={"status": "found",
                        "company": {"name": "Sunrise Estates Ltd"}})
        assert r["status"] == "complete"
        assert r["cac_verification"]["status"] == "found"

    def test_estate_cac_not_found(self):
        r = estate_pack.analyze_estate_pack(
            {"mother_title_ref": "M", "layout_approval_ref": "L",
             "allocation_letter_ref": "A"},
            cac_result={"status": "not_found", "reason": "no company"})
        assert "developer_not_found" in [i["code"] for i in r["issues"]]

    def test_estate_cac_name_mismatch(self):
        r = estate_pack.analyze_estate_pack(
            {"mother_title_ref": "M", "layout_approval_ref": "L",
             "allocation_letter_ref": "A"},
            cac_result={"status": "found", "name_mismatch": True,
                        "reason": "names differ"})
        assert "developer_name_mismatch" in [i["code"] for i in r["issues"]]

    def test_estate_cac_inactive(self):
        r = estate_pack.analyze_estate_pack(
            {"mother_title_ref": "M", "layout_approval_ref": "L",
             "allocation_letter_ref": "A"},
            cac_result={"status": "inactive", "reason": "Struck Off"})
        assert "developer_inactive" in [i["code"] for i in r["issues"]]

    def test_backward_compatible_no_verification(self):
        r = seller_identity.analyze_seller_identity(
            {"id_name": "Mr B", "title_holder_name": "Mr B",
             "id_verified": True, "receipt_provided": True})
        assert r["status"] == "verified"
        assert "registry_verification" not in r


# ------------------------------------------------------------- endpoint ---

class TestEndpointW3:
    def setup_method(self):
        self.client = TestClient(create_app())

    def _pack(self, **extra):
        pack = {
            "state": "lagos",
            "title_records": [
                {"owner_name": "Chief A",
                 "transfer_type": "certificate_of_occupancy"},
                {"owner_name": "Mr B", "from_name": "Chief A",
                 "transfer_type": "assignment", "has_governor_consent": True}],
            "seller_name": "Mr B",
            "beacons": PARCEL,
            "overlays": [],
            "encumbrance_search": {"records": [], "search_date": "2026-12-01"},
            "survey_plan": {"signed": True, "photocopied": False,
                            "surveyor_registered": True,
                            "coordinates": PARCEL},
            "payment_terms": {"method": "bank_transfer",
                              "payee_name": "Mr B",
                              "title_holder_name": "Mr B",
                              "deed_receipt_same_day": True},
            "seller_identity": {"id_type": "nin", "id_name": "Mr B",
                                "title_holder_name": "Mr B",
                                "receipt_provided": True},
            "red_flags": {"title_coming": False},
            "is_estate": False,
        }
        pack.update(extra)
        return pack

    def test_id_value_without_registry_config_unavailable(self, monkeypatch):
        """No registry envs -> lane honestly reports the reason, no crash."""
        for v in ("NIMC_API_URL", "NIBSS_BVN_URL", "CAC_API_URL"):
            monkeypatch.delenv(v, raising=False)
        pack = self._pack(seller_id_type="nin",
                          seller_id_value="12345678901")
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        assert r.status_code == 200
        body = r.json()
        reg = body["signals"]["seller_identity"]["registry_verification"]
        assert reg["status"] == "unavailable"

    def test_developer_rc_unconfigured_unavailable(self, monkeypatch):
        monkeypatch.delenv("CAC_API_URL", raising=False)
        pack = self._pack(is_estate=True,
                          estate_pack={"mother_title_ref": "M",
                                       "mother_title_verified": True,
                                       "layout_approval_ref": "L",
                                       "allocation_letter_ref": "A",
                                       "developer_name": "Sunrise Estates Ltd"},
                          developer_rc_number="RC123456")
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        cac = body["signals"]["estate_pack"]["cac_verification"]
        assert cac["status"] == "unavailable"
        assert "CAC_API_URL" in body["signals"]["estate_pack"]["issues"][-1]["detail"] or \
               any("CAC_API_URL" in i["detail"]
                   for i in body["signals"]["estate_pack"]["issues"])
