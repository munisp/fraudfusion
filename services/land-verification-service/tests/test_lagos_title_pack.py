"""Round 30 tests: Lagos title-check pack.

Covers the Lands Bureau playbook additions:

  * title_ladder: consent gaps on statutory resales, seller-vs-chain
    mismatch, deed chain gaps, excision flags ("in process" is not a title,
    no gazette ref is not verifiable).
  * gazette: excision coverage = polygon containment (a gazette that does
    not cover the parcel's coordinates is a scam, not a formality);
    unavailable honestly when inputs are missing.
  * chart_survey: free / committed against acquisition overlays; None
    overlays -> honest unavailable (Surveyor-General fallback named).
  * price_benchmarks: 30-50% below the corridor floor = the title is not
    what is claimed; unknown areas degrade honestly.
  * perfection_costs: ~3% statutory package math; provisional basis when
    only the purchase price is known; prime-corridor advisory.
  * field_report: omo-onile claim / beacon mismatch are hard signals;
    skipped ground-truthing is a coverage penalty; "no road -> price as
    bush" advisory.
  * the composed POST /api/v1/lagos/title-check endpoint.

Run: python3 -m pytest tests/test_lagos_title_pack.py -q
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api import field_report, gazette, geospatial, perfection_costs, \
    price_benchmarks, title_ladder  # noqa: E402
from api.main import create_app  # noqa: E402

# Square-ish Lagos polygons (lat, lon).
OUTER = [[6.4, 3.3], [6.5, 3.3], [6.5, 3.4], [6.4, 3.4]]
INSIDE = [[6.42, 3.32], [6.44, 3.32], [6.44, 3.34], [6.42, 3.34]]
OUTSIDE = [[6.6, 3.5], [6.7, 3.5], [6.7, 3.6], [6.6, 3.6]]
CROSSING = [[6.3, 3.35], [6.45, 3.35], [6.45, 3.37], [6.3, 3.37]]


# ------------------------------------------------------- title ladder ---

def _statutory_chain(with_consent=True):
    return [
        {"owner_name": "Chief A", "transfer_type": "certificate_of_occupancy",
         "transfer_date": "2010-01-01"},
        {"owner_name": "Mr B", "from_name": "Chief A",
         "transfer_type": "assignment", "transfer_date": "2015-01-01",
         "has_governor_consent": with_consent, "deed_ref": "DD/15/01"},
    ]


class TestTitleLadder:
    def test_clean_statutory_chain(self):
        r = title_ladder.analyze_title_ladder(
            _statutory_chain(True), seller_name="Mr B")
        assert r["ladder"] == "statutory"
        assert r["issues"] == [] and r["score_penalty"] == 0

    def test_consent_gap_defective(self):
        r = title_ladder.analyze_title_ladder(_statutory_chain(False))
        assert any(i["code"] == "consent_gap" for i in r["issues"])
        assert r["score_penalty"] >= 30

    def test_consent_unknown_honest(self):
        chain = _statutory_chain(True)
        del chain[1]["has_governor_consent"]
        r = title_ladder.analyze_title_ladder(chain)
        assert any(i["code"] == "consent_unknown" for i in r["issues"])
        assert r["score_penalty"] == 10

    def test_seller_chain_mismatch(self):
        r = title_ladder.analyze_title_ladder(
            _statutory_chain(True), seller_name="Mr C")
        assert any(i["code"] == "seller_chain_mismatch" for i in r["issues"])
        assert r["score_penalty"] >= 35

    def test_chain_gap_detected(self):
        chain = _statutory_chain(True)
        chain.append({"owner_name": "Mr D", "from_name": "Mr X",
                      "transfer_type": "assignment", "transfer_date": "2020-01-01",
                      "has_governor_consent": True})
        r = title_ladder.analyze_title_ladder(chain)
        assert any(i["code"] == "chain_gap" for i in r["issues"])

    def test_excision_in_process_red_flag(self):
        r = title_ladder.analyze_title_ladder([
            {"owner_name": "Family X", "transfer_type": "excision",
             "gazette_status": "in_process"}])
        assert any(i["code"] == "excision_in_process" for i in r["issues"])

    def test_excision_without_gazette(self):
        r = title_ladder.analyze_title_ladder([
            {"owner_name": "Family X", "transfer_type": "excision"}])
        assert any(i["code"] == "excision_without_gazette" for i in r["issues"])

    def test_no_history(self):
        r = title_ladder.analyze_title_ladder([])
        assert r["score_penalty"] == 40


# ------------------------------------------------- geospatial / gazette ---

class TestPolygonContains:
    def test_inside_contained(self):
        assert geospatial.polygon_contains(OUTER, INSIDE) is True

    def test_outside_not_contained(self):
        assert geospatial.polygon_contains(OUTER, OUTSIDE) is False

    def test_crossing_edge_not_contained(self):
        assert geospatial.polygon_contains(OUTER, CROSSING) is False


class TestExcisionCoverage:
    def test_covered(self):
        r = gazette.excision_coverage(
            INSIDE, {"gazette_ref": "GZ/2019/045", "polygon": OUTER})
        assert r["status"] == "covered"

    def test_outside_gazette(self):
        r = gazette.excision_coverage(
            OUTSIDE, {"gazette_ref": "GZ/2019/045", "polygon": OUTER})
        assert r["status"] == "outside_gazette"

    def test_no_record_unavailable(self):
        r = gazette.excision_coverage(INSIDE, None)
        assert r["status"] == "unavailable"
        assert "Lands Bureau" in r["reason"]

    def test_bad_parcel_unavailable(self):
        r = gazette.excision_coverage("garbage", {"polygon": OUTER})
        assert r["status"] == "unavailable"


class TestChartSurvey:
    def test_free_when_no_hits(self):
        road = {"type": "road", "name": "Lekki-Epe Expwy", "polygon": OUTSIDE}
        r = gazette.chart_survey(INSIDE, [road])
        assert r["status"] == "free"

    def test_committed_on_overlap(self):
        acquisition = {"type": "acquisition", "name": "FG rail corridor",
                       "polygon": OUTER}
        r = gazette.chart_survey(INSIDE, [acquisition])
        assert r["status"] == "committed"
        assert r["overlays_hit"][0]["type"] == "acquisition"

    def test_none_overlays_unavailable(self):
        r = gazette.chart_survey(INSIDE, None)
        assert r["status"] == "unavailable"
        assert "Surveyor-General" in r["reason"]


# ------------------------------------------------------- price benchmark ---

class TestPriceBenchmark:
    def test_suspiciously_cheap_lekki(self):
        r = price_benchmarks.check_asking_price("lekki_phase_1", 150_000_000)
        assert r["status"] == "below_suspicious"
        assert r["penalty"] == 25

    def test_within_band(self):
        r = price_benchmarks.check_asking_price("ibeju_lekki_bogije", 18_000_000)
        assert r["status"] == "within_band"
        assert r["penalty"] == 0

    def test_above_review(self):
        r = price_benchmarks.check_asking_price("ibeju_lekki_interior", 15_000_000)
        assert r["status"] == "above_review"

    def test_unknown_area_unavailable(self):
        r = price_benchmarks.check_asking_price("mushin", 5_000_000)
        assert r["status"] == "unavailable"

    def test_tier_mismatch_flagged(self):
        r = price_benchmarks.check_asking_price(
            "ibeju_lekki_bogije", 12_000_000, title_tier="statutory")
        assert "tier_mismatch" in r

    def test_provenance_surfaced(self):
        r = price_benchmarks.check_asking_price("sangotedo_abijo_gra", 40_000_000)
        assert r["provenance"]["last_updated"]


# ------------------------------------------------------- perfection costs ---

class TestPerfectionCosts:
    def test_statutory_math(self):
        r = perfection_costs.estimate_perfection_costs(
            purchase_price_ngn=100_000_000)
        assert r["status"] == "estimated"
        assert r["line_items_ngn"]["consent_fee"] == 1_500_000
        assert r["line_items_ngn"]["capital_gains_tax"] == 500_000
        assert r["line_items_ngn"]["stamp_duty"] == 500_000
        assert r["line_items_ngn"]["registration"] == 500_000
        assert r["total_ngn"] == 3_000_000
        assert r["basis"] == "purchase_price"

    def test_assessed_basis_not_provisional(self):
        r = perfection_costs.estimate_perfection_costs(
            purchase_price_ngn=100_000_000, assessed_value_ngn=200_000_000)
        assert r["basis"] == "assessed_value"
        assert r["total_ngn"] == 6_000_000

    def test_unavailable_without_values(self):
        r = perfection_costs.estimate_perfection_costs()
        assert r["status"] == "unavailable"

    def test_prime_advisory(self):
        r = perfection_costs.estimate_perfection_costs(
            purchase_price_ngn=800_000_000, area_tier="prime")
        assert any("10-15%" in a for a in r["advisories"])


# --------------------------------------------------------- field report ---

class TestFieldReport:
    def test_omo_onile_hard_signal(self):
        r = field_report.analyze_field_report({"omo_onile_claim": True})
        assert any(f["code"] == "omo_onile_claim" for f in r["factors"])
        assert r["score_penalty"] >= 30

    def test_beacon_mismatch(self):
        r = field_report.analyze_field_report({"beacon_match": False})
        assert any(f["code"] == "beacon_mismatch" for f in r["factors"])

    def test_clean_report_zero(self):
        r = field_report.analyze_field_report({
            "neighbour_interviews": 3, "baale_attestation": True,
            "weekday_visit": True, "weekend_visit": True,
            "beacon_match": True, "gps_self_taken": True,
            "omo_onile_claim": False, "family_dispute_reported": False,
            "road_infrastructure": "present"})
        assert r["score_penalty"] == 0
        assert r["factors"] == []

    def test_bush_pricing_advisory(self):
        r = field_report.analyze_field_report({"road_infrastructure": "none"})
        assert any("bush" in a for a in r["advisories"])

    def test_absent_inputs_unavailable(self):
        r = field_report.analyze_field_report({})
        assert "beacon_match" in r["unavailable_inputs"]


# ------------------------------------------------------ composed endpoint ---

@pytest.fixture()
def client():
    return TestClient(create_app())


class TestLagosTitleCheckEndpoint:
    def test_clean_statutory_verdict_clear(self, client):
        body = {
            "title_records": _statutory_chain(True),
            "seller_name": "Mr B",
            "beacons": INSIDE,
            "overlays": [{"type": "road", "name": "Lekki-Epe", "polygon": OUTSIDE}],
            "asking_price_ngn": 800_000_000,
            "area": "lekki_phase_1",
            "purchase_price_ngn": 800_000_000,
            # Round 31: the deal gate requires verified search + survey plan
            "encumbrance_search": {"records": [], "search_date": "2026-12-01"},
            "survey_plan": {"signed": True, "photocopied": False,
                            "surveyor_registered": True,
                            "coordinates": INSIDE},
            # Round 31 lanes verified clean (standalone purchase)
            "is_estate": False,
            "payment_terms": {"method": "bank_transfer", "payee_name": "Mr B",
                              "title_holder_name": "Mr B",
                              "deed_receipt_same_day": True},
            "seller_identity": {"id_type": "nin", "id_name": "Mr B",
                                "title_holder_name": "Mr B",
                                "id_verified": True,
                                "receipt_provided": True},
            "red_flags": {"title_coming": False},
        }
        resp = client.post("/api/v1/lagos/title-check", json=body)
        assert resp.status_code == 200
        data = resp.json()
        assert data["verdict"] == "clear"
        assert data["deal_gate"]["status"] == "proceed"
        assert data["signals"]["perfection_estimate"]["status"] == "estimated"
        assert data["signals"]["chart_survey"]["status"] == "free"

    def test_scam_pack_high_risk(self, client):
        """The playbook's worst case: excision in process, seller not the
        recorded owner, outside the gazette, committed overlay, and a price
        60% below the corridor floor — must score high_risk AND be blocked
        by the deal gate (Round 31)."""
        body = {
            "title_records": [
                {"owner_name": "Family X", "transfer_type": "excision",
                 "gazette_status": "in_process"}],
            "seller_name": "Mr C",
            "beacons": OUTSIDE,
            "gazette_record": {"gazette_ref": "GZ/2019/045", "polygon": OUTER},
            "overlays": [{"type": "acquisition", "name": "FG corridor",
                          "polygon": OUTSIDE}],
            "asking_price_ngn": 1_000_000,
            "area": "ibeju_lekki_interior",
            "field_report": {"omo_onile_claim": True, "beacon_match": False},
        }
        resp = client.post("/api/v1/lagos/title-check", json=body)
        assert resp.status_code == 200
        data = resp.json()
        assert data["band"] == "high_risk"
        assert data["verdict"] == "blocked"  # committed overlay + no search
        codes = {f["code"] for f in data["factors"]}
        assert "title_ladder" in codes
        assert "gazette_outside" in codes
        assert "chart_committed" in codes
        assert "price_vs_benchmark" in codes
        assert "field_report" in codes

    def test_absent_inputs_honest_unavailable(self, client):
        resp = client.post("/api/v1/lagos/title-check", json={})
        assert resp.status_code == 200
        data = resp.json()
        assert data["signals"]["gazette_coverage"]["status"] == "unavailable"
        assert data["signals"]["chart_survey"]["status"] == "unavailable"
        assert data["signals"]["price_benchmark"]["status"] == "unavailable"
        assert data["signals"]["perfection_estimate"]["status"] == "unavailable"
        assert data["signals"]["field_report"]["status"] == "unavailable"
