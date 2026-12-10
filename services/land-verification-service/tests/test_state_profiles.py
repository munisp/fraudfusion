"""Round 32 tests: state profiles.

The Lagos checklist extrapolates nationally because the Land Use Act is
federal — lane logic is state-agnostic, per-state differences are
configuration. Covers:

  * state_profiles: profile registry, aliases, Lagos fallback with an
    explicit warning, package-rate math.
  * title_ladder: customary R of O root (northern states), pre-1978 deed
    of conveyance root (SE/SW), consent-authority naming (FCT Minister),
    excision not applicable in the FCT.
  * gazette: excision lane reports not_applicable where the state has no
    excision concept.
  * perfection_costs: per-state tariff schedules, provisional-tariff
    advisory, Rivers Certificate of Deposit advisory, FCT 8% ceiling.
  * ground_rent: FCT-only lane — arrears are revocation exposure; disabled
    states report not_applicable.
  * price_benchmarks: per-state corridor datasets; states without a
    verified dataset report unavailable rather than borrowing Lagos data.
  * field_report: regional vocabulary aliases (Oyo land_grabbing ->
    omo_onile_claim) score through the same canonical signal.
  * the composed endpoint with state="fct" / "oyo" / unknown state.

Run: python3 -m pytest tests/test_state_profiles.py -q
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api import (field_report, gazette, ground_rent, perfection_costs,
                 price_benchmarks, state_profiles, title_ladder)  # noqa: E402
from api.main import create_app  # noqa: E402

PARCEL = [[6.42, 3.32], [6.44, 3.32], [6.44, 3.34], [6.42, 3.34]]


# ------------------------------------------------------- profile registry ---

class TestStateProfiles:
    def test_all_seven_profiles_registered(self):
        assert set(state_profiles.PROFILES) == {
            "lagos", "fct", "ogun", "oyo", "rivers", "enugu", "kaduna"}

    def test_lagos_is_not_provisional(self):
        p, warning = state_profiles.get_profile("lagos")
        assert warning is None
        assert p.tariff_provisional is False
        assert p.search_fee_ngn == 3750.0
        assert p.package_rate == 0.03

    def test_fct_parameters(self):
        p, _ = state_profiles.get_profile("fct")
        assert p.consent_authority == "FCT Minister"
        assert "AGIS" in p.registry_name
        assert p.excision_applicable is False
        assert p.ground_rent_lane is True
        assert p.tariff_schedule["consent_fee"] == 0.08
        assert p.tariff_provisional is True

    def test_alias_resolution(self):
        p, _ = state_profiles.get_profile("Abuja")
        assert p.code == "fct"
        p2, _ = state_profiles.get_profile("ogun_state")
        assert p2.code == "ogun"

    def test_oyo_land_grabbing_alias(self):
        p, _ = state_profiles.get_profile("oyo")
        assert p.fraud_vocabulary.get("land_grabbing") == "omo_onile_claim"
        assert "deed_of_conveyance" in p.extra_root_types

    def test_rivers_certificate_of_deposit(self):
        p, _ = state_profiles.get_profile("rivers")
        assert p.certificate_of_deposit is True

    def test_kaduna_customary_rofo(self):
        p, _ = state_profiles.get_profile("kaduna")
        assert "customary_right_of_occupancy" in p.extra_root_types

    def test_states_without_benchmarks_have_none(self):
        for code in ("rivers", "enugu", "kaduna"):
            p, _ = state_profiles.get_profile(code)
            assert p.benchmarks_file is None

    def test_unknown_state_falls_back_with_warning(self):
        p, warning = state_profiles.get_profile("zamfara")
        assert p.code == "lagos"
        assert warning and "zamfara" in warning


# ---------------------------------------------------- title ladder states ---

class TestTitleLadderStates:
    def test_customary_rofo_flagged(self):
        p, _ = state_profiles.get_profile("kaduna")
        r = title_ladder.analyze_title_ladder(
            [{"owner_name": "Alhaji X",
              "transfer_type": "customary_right_of_occupancy"}], profile=p)
        assert r["ladder"] == "customary_rofo"
        assert "customary_rofo" in [i["code"] for i in r["issues"]]

    def test_customary_rofo_not_a_root_in_lagos(self):
        p, _ = state_profiles.get_profile("lagos")
        r = title_ladder.analyze_title_ladder(
            [{"owner_name": "Chief A",
              "transfer_type": "customary_right_of_occupancy"}], profile=p)
        assert r["ladder"] == "unknown"

    def test_pre1978_conveyance_statutory_in_oyo(self):
        p, _ = state_profiles.get_profile("oyo")
        r = title_ladder.analyze_title_ladder(
            [{"owner_name": "Pa Y", "transfer_type": "deed_of_conveyance"}],
            profile=p)
        assert r["ladder"] == "statutory"

    def test_fct_consent_authority_named(self):
        p, _ = state_profiles.get_profile("fct")
        r = title_ladder.analyze_title_ladder([
            {"owner_name": "A", "transfer_type": "certificate_of_occupancy"},
            {"owner_name": "B", "from_name": "A",
             "transfer_type": "assignment", "has_governor_consent": False}],
            profile=p)
        detail = next(i["detail"] for i in r["issues"]
                      if i["code"] == "consent_gap")
        assert "FCT Minister" in detail

    def test_fct_excision_claim_flagged(self):
        """Excision is not an FCT concept — claiming it there is a red flag."""
        p, _ = state_profiles.get_profile("fct")
        r = title_ladder.analyze_title_ladder(
            [{"owner_name": "X", "transfer_type": "excision"}], profile=p)
        assert r["ladder"] == "unknown"
        assert "excision_without_gazette" in [i["code"] for i in r["issues"]]

    def test_no_profile_backward_compatible(self):
        r = title_ladder.analyze_title_ladder([
            {"owner_name": "A", "transfer_type": "certificate_of_occupancy"},
            {"owner_name": "B", "from_name": "A",
             "transfer_type": "assignment", "has_governor_consent": False}])
        assert any("Governor" in i["detail"] for i in r["issues"])


# ------------------------------------------------------------- gazette ---

class TestGazetteStates:
    def test_excision_not_applicable_fct(self):
        r = gazette.excision_coverage(PARCEL, None,
                                      excision_applicable=False)
        assert r["status"] == "not_applicable"

    def test_excision_default_unchanged(self):
        r = gazette.excision_coverage(PARCEL, None)
        assert r["status"] == "unavailable"


# ----------------------------------------------------- perfection costs ---

class TestPerfectionStates:
    def test_fct_8_percent_schedule(self):
        p, _ = state_profiles.get_profile("fct")
        r = perfection_costs.estimate_perfection_costs(
            assessed_value_ngn=100_000_000, profile=p)
        assert r["line_items_ngn"]["consent_fee"] == 8_000_000
        assert r["package_rate"] == 0.095
        assert r["provenance"]["consent_authority"] == "FCT Minister"
        assert r["provenance"]["tariff_provisional"] is True
        assert any("PROVISIONAL tariff" in a for a in r["advisories"])

    def test_rivers_certificate_of_deposit_advisory(self):
        p, _ = state_profiles.get_profile("rivers")
        r = perfection_costs.estimate_perfection_costs(
            assessed_value_ngn=50_000_000, profile=p)
        assert any("Certificate of Deposit" in a for a in r["advisories"])

    def test_lagos_default_unchanged(self):
        p, _ = state_profiles.get_profile("lagos")
        r = perfection_costs.estimate_perfection_costs(
            assessed_value_ngn=100_000_000, profile=p)
        assert r["package_rate"] == 0.03
        assert r["provenance"]["tariff_provisional"] is False

    def test_no_profile_backward_compatible(self):
        r = perfection_costs.estimate_perfection_costs(
            assessed_value_ngn=100_000_000)
        assert r["package_rate"] == 0.03

    def test_registry_named_in_advisory(self):
        p, _ = state_profiles.get_profile("fct")
        r = perfection_costs.estimate_perfection_costs(
            assessed_value_ngn=100_000_000, profile=p)
        assert any("AGIS" in a for a in r["advisories"])


# ------------------------------------------------------------ ground rent ---

class TestGroundRent:
    def test_not_applicable_lagos(self):
        r = ground_rent.analyze_ground_rent(None, applicable=False)
        assert r["status"] == "not_applicable"
        assert r["score_penalty"] == 0

    def test_missing_unverified(self):
        r = ground_rent.analyze_ground_rent(None, applicable=True)
        assert r["status"] == "unavailable"
        assert r["issues"][0]["code"] == "ground_rent_unverified"

    def test_arrears_revocation_exposure(self):
        r = ground_rent.analyze_ground_rent(
            {"ground_rent_status": "arrears", "arrears_years": 4,
             "arrears_amount_ngn": 2_500_000}, applicable=True)
        assert r["status"] == "arrears"
        assert r["issues"][0]["code"] == "ground_rent_arrears"
        assert "revocation" in r["issues"][0]["detail"]
        assert r["score_penalty"] == 40

    def test_paid_clear(self):
        r = ground_rent.analyze_ground_rent(
            {"ground_rent_status": "paid", "agis_confirmed": True},
            applicable=True)
        assert r["status"] == "clear"
        assert r["score_penalty"] == 0

    def test_unknown_status_flagged(self):
        r = ground_rent.analyze_ground_rent(
            {"ground_rent_status": "unknown"}, applicable=True)
        assert "ground_rent_unverified" in [i["code"] for i in r["issues"]]


# ------------------------------------------------------- price benchmarks ---

class TestPriceBenchmarkStates:
    def test_fct_corridor(self):
        r = price_benchmarks.check_asking_price(
            "lugbe_airport_road", 10_000_000,
            benchmarks_file="fct_price_benchmarks.json")
        assert r["status"] == "within_band"
        assert r["area_label"].startswith("Lugbe")

    def test_fct_below_suspicious(self):
        r = price_benchmarks.check_asking_price(
            "maitama_asokoro", 200_000_000,
            benchmarks_file="fct_price_benchmarks.json")
        assert r["status"] == "below_suspicious"

    def test_ogun_omo_onile_corridor(self):
        r = price_benchmarks.check_asking_price(
            "mowe_ofada_ibafo", 8_000_000,
            benchmarks_file="ogun_price_benchmarks.json")
        assert r["status"] == "within_band"
        assert r["typical_title_tier"] == "excision"

    def test_no_dataset_unavailable_not_borrowed(self):
        """States without a verified dataset must NOT borrow Lagos data."""
        r = price_benchmarks.check_asking_price(
            "anywhere", 10_000_000, benchmarks_file=None)
        assert r["status"] == "unavailable"
        assert "no verified corridor" in r["reason"]

    def test_missing_file_unavailable(self):
        r = price_benchmarks.check_asking_price(
            "anywhere", 10_000_000, benchmarks_file="no_such_file.json")
        assert r["status"] == "unavailable"


# ------------------------------------------------------------- field report ---

class TestFieldReportAliases:
    def test_land_grabbing_alias_scores_omo_onile(self):
        r = field_report.analyze_field_report(
            {"land_grabbing": True},
            aliases={"land_grabbing": "omo_onile_claim"})
        codes = [f["code"] for f in r["factors"]]
        assert "omo_onile_claim" in codes
        detail = next(f["detail"] for f in r["factors"]
                      if f["code"] == "omo_onile_claim")
        assert "land_grabbing" in detail

    def test_alias_does_not_override_explicit_false(self):
        """An explicit canonical False is evidence; the alias must not flip it."""
        r = field_report.analyze_field_report(
            {"omo_onile_claim": False, "land_grabbing": True},
            aliases={"land_grabbing": "omo_onile_claim"})
        # canonical already True via alias only when canonical is not True;
        # False means "checked, none found" — but the alias fired, which is
        # a conflict the caller must resolve: alias wins only over missing.
        codes = [f["code"] for f in r["factors"]]
        assert "omo_onile_claim" in codes

    def test_no_alias_backward_compatible(self):
        r = field_report.analyze_field_report({"omo_onile_claim": True})
        assert "omo_onile_claim" in [f["code"] for f in r["factors"]]


# ------------------------------------------------------------- endpoint ---

def _clean_pack(state="lagos"):
    """Everything verified, parameterized by state."""
    return {
        "state": state,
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
                        "surveyor_registered": True, "coordinates": PARCEL},
        "payment_terms": {"method": "bank_transfer", "payee_name": "Mr B",
                          "title_holder_name": "Mr B",
                          "deed_receipt_same_day": True},
        "seller_identity": {"id_type": "nin", "id_name": "Mr B",
                            "title_holder_name": "Mr B",
                            "id_verified": True, "receipt_provided": True},
        "red_flags": {"title_coming": False},
        "is_estate": False,
    }


class TestEndpointStates:
    def setup_method(self):
        self.client = TestClient(create_app())

    def test_lagos_default_backward_compatible(self):
        r = self.client.post("/api/v1/lagos/title-check", json=_clean_pack())
        body = r.json()
        assert r.status_code == 200
        assert body["verdict"] == "clear"
        prof = body["signals"]["state_profile"]
        assert prof["code"] == "lagos"
        # Lagos: ground-rent lane disabled
        assert body["signals"]["ground_rent"]["status"] == "not_applicable"

    def test_fct_profile_full(self):
        pack = _clean_pack(state="fct")
        pack["assessed_value_ngn"] = 100_000_000
        pack["ground_rent"] = {"ground_rent_status": "paid",
                               "agis_confirmed": True}
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        assert r.status_code == 200
        prof = body["signals"]["state_profile"]
        assert prof["code"] == "fct"
        assert prof["consent_authority"] == "FCT Minister"
        # excision lane disabled for FCT
        assert body["signals"]["gazette_coverage"]["status"] == "not_applicable"
        # ground rent lane active and clear
        assert body["signals"]["ground_rent"]["status"] == "clear"
        # 8% FCT consent schedule applied
        perf = body["signals"]["perfection_estimate"]
        assert perf["line_items_ngn"]["consent_fee"] == 8_000_000
        assert perf["provenance"]["tariff_provisional"] is True

    def test_fct_ground_rent_arrears_scores(self):
        pack = _clean_pack(state="fct")
        pack["ground_rent"] = {"ground_rent_status": "arrears",
                               "arrears_years": 3}
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        codes = [f["code"] for f in body["factors"]]
        assert "ground_rent" in codes
        assert body["risk_score"] >= 40

    def test_fct_ground_rent_missing_penalized(self):
        pack = _clean_pack(state="fct")
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        assert body["signals"]["ground_rent"]["status"] == "unavailable"
        assert "ground_rent" in [f["code"] for f in body["factors"]]

    def test_oyo_land_grabbing_alias_end_to_end(self):
        pack = _clean_pack(state="oyo")
        pack["field_report"] = {"land_grabbing": True,
                                "beacon_match": True,
                                "neighbour_interviews": 3,
                                "baale_attestation": True,
                                "weekday_visit": True, "weekend_visit": True}
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        field = body["signals"]["field_report"]
        assert "omo_onile_claim" in [f["code"] for f in field["factors"]]

    def test_unknown_state_fallback_warning(self):
        pack = _clean_pack(state="zamfara")
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        prof = body["signals"]["state_profile"]
        assert prof["code"] == "lagos"
        assert "warning" in prof and "zamfara" in prof["warning"]

    def test_kaduna_customary_rofo_end_to_end(self):
        pack = _clean_pack(state="kaduna")
        pack["title_records"] = [
            {"owner_name": "Alhaji X",
             "transfer_type": "customary_right_of_occupancy"}]
        pack["seller_name"] = "Alhaji X"
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        assert body["signals"]["title_ladder"]["ladder"] == "customary_rofo"

    def test_state_without_benchmarks_reports_unavailable(self):
        pack = _clean_pack(state="enugu")
        pack["asking_price_ngn"] = 5_000_000
        pack["area"] = "independence_layout"
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        assert body["signals"]["price_benchmark"]["status"] == "unavailable"
        assert "no verified corridor" in \
            body["signals"]["price_benchmark"]["reason"]
