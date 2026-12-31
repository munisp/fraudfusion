"""Round 31 tests: Lagos buyer-checklist lanes.

Covers the gaps from the uploaded "Lagos Land Title Checklist":

  * encumbrances: active mortgage/caveat/charge/litigation on the register;
    stale search warning; no search -> honest unavailable.
  * deal_gate: the DEAL RULE — no verified search + charting = no payment;
    a low score with missing verification is still blocked.
  * estate_pack: mother title / layout approval / allocation letter for
    estate allocations; standalone parcels -> not_applicable.
  * survey_plan: unsigned, photocopied, unregistered-surveyor, and
    coordinate-mismatch detection; None -> unavailable.
  * payment_terms: cash, third-party accounts, payee-vs-holder mismatch,
    urgency pressure — the land-side mirror of the BEC detector.
  * seller_identity: ID-name mismatch, unverified ID, missing receipt.
  * red_flags: behavioral walk-away signals; None -> unavailable.
  * perfection_costs: Blue Book effective-date provenance.
  * the composed POST /api/v1/lagos/title-check endpoint with deal gate.

Run: python3 -m pytest tests/test_lagos_buyer_checklist.py -q
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api import (deal_gate, encumbrances, estate_pack, payment_terms,
                 perfection_costs, red_flags, seller_identity, survey_plan,
                 title_ladder)  # noqa: E402
from api.main import create_app  # noqa: E402

PARCEL = [[6.42, 3.32], [6.44, 3.32], [6.44, 3.34], [6.42, 3.34]]
OTHER_PLOT = [[6.6, 3.5], [6.7, 3.5], [6.7, 3.6], [6.6, 3.6]]


# -------------------------------------------------------- encumbrances ---

class TestEncumbrances:
    def test_no_search_unavailable(self):
        r = encumbrances.analyze_encumbrances(None)
        assert r["status"] == "unavailable"
        assert r["issues"][0]["code"] == "no_search"
        assert r["score_penalty"] == 25

    def test_clean_search(self):
        r = encumbrances.analyze_encumbrances(
            {"records": [], "search_date": "2026-12-01"})
        assert r["status"] == "clean"
        assert r["score_penalty"] == 0

    def test_active_mortgage(self):
        r = encumbrances.analyze_encumbrances({"records": [
            {"type": "mortgage", "status": "active",
             "detail": "ABC Bank mortgage deed"}], "search_date": "2026-12-01"})
        assert r["status"] == "encumbered"
        assert "active_mortgage" in [i["code"] for i in r["issues"]]

    def test_litigation_and_caveat(self):
        r = encumbrances.analyze_encumbrances({"records": [
            {"type": "litigation", "status": "active"},
            {"type": "caveat", "status": "active"}]})
        codes = [i["code"] for i in r["issues"]]
        assert "litigation_active" in codes and "caveat_registered" in codes

    def test_discharged_mortgage_ignored(self):
        r = encumbrances.analyze_encumbrances({"records": [
            {"type": "mortgage", "status": "discharged"}]})
        assert r["status"] == "clean"

    def test_stale_search(self):
        r = encumbrances.analyze_encumbrances(
            {"records": [], "search_date": "2026-01-01"})
        assert "search_outdated" in [i["code"] for i in r["issues"]]

    def test_penalty_cap(self):
        r = encumbrances.analyze_encumbrances({"records": [
            {"type": "mortgage", "status": "active"},
            {"type": "caveat", "status": "active"},
            {"type": "charge", "status": "active"},
            {"type": "litigation", "status": "active"}]})
        assert r["score_penalty"] <= 70


# ------------------------------------------------------------ deal gate ---

def _clean_signals():
    return {
        "title_ladder": {"issues": []},
        "gazette_coverage": {"status": "covered"},
        "chart_survey": {"status": "free"},
        "encumbrances": {"status": "clean"},
        "survey_plan": {"status": "authentic"},
    }


class TestDealGate:
    def test_clean_signals_proceed(self):
        g = deal_gate.evaluate_deal_gate(_clean_signals())
        assert g["status"] == "proceed"
        assert g["blockers"] == []
        assert "No verified search" in g["rule"]

    def test_search_unverified_blocks(self):
        sig = _clean_signals()
        sig["encumbrances"] = {"status": "unavailable"}
        g = deal_gate.evaluate_deal_gate(sig)
        assert g["status"] == "blocked"
        assert any(b["code"] == "search_unverified" for b in g["blockers"])

    def test_charting_unverified_blocks(self):
        sig = _clean_signals()
        sig["chart_survey"] = {"status": "unavailable"}
        g = deal_gate.evaluate_deal_gate(sig)
        assert g["status"] == "blocked"
        assert any(b["code"] == "charting_unverified" for b in g["blockers"])

    def test_committed_overlay_blocks(self):
        sig = _clean_signals()
        sig["chart_survey"] = {"status": "committed", "detail": "acquisition"}
        assert deal_gate.evaluate_deal_gate(sig)["status"] == "blocked"

    def test_encumbered_blocks(self):
        sig = _clean_signals()
        sig["encumbrances"] = {"status": "encumbered",
                               "active_encumbrances": ["mortgage"]}
        g = deal_gate.evaluate_deal_gate(sig)
        assert g["status"] == "blocked"
        assert any(b["code"] == "active_encumbrance" for b in g["blockers"])

    def test_seller_chain_mismatch_blocks(self):
        sig = _clean_signals()
        sig["title_ladder"] = {"issues": [
            {"code": "seller_chain_mismatch", "detail": "seller not owner"}]}
        assert deal_gate.evaluate_deal_gate(sig)["status"] == "blocked"

    def test_multiple_blockers_accumulate(self):
        sig = _clean_signals()
        sig["encumbrances"] = {"status": "unavailable"}
        sig["chart_survey"] = {"status": "unavailable"}
        sig["survey_plan"] = {"status": "unavailable"}
        g = deal_gate.evaluate_deal_gate(sig)
        assert len(g["blockers"]) == 3


# ---------------------------------------------------------- estate pack ---

class TestEstatePack:
    def test_standalone_not_applicable(self):
        r = estate_pack.analyze_estate_pack(None, is_estate=False)
        assert r["status"] == "not_applicable"
        assert r["score_penalty"] == 0

    def test_estate_pack_missing_unavailable(self):
        r = estate_pack.analyze_estate_pack(None, is_estate=True)
        assert r["status"] == "unavailable"
        assert r["issues"][0]["code"] == "pack_unavailable"

    def test_complete_pack(self):
        r = estate_pack.analyze_estate_pack({
            "mother_title_ref": "LAG/CofO/1234",
            "mother_title_verified": True,
            "layout_approval_ref": "MPP/LA/99",
            "allocation_letter_ref": "EST/AL/45",
            "plot_number": "45",
            "developer_registered": True})
        assert r["status"] == "complete"
        assert r["score_penalty"] == 0

    def test_no_mother_title(self):
        r = estate_pack.analyze_estate_pack({
            "layout_approval_ref": "MPP/LA/99",
            "allocation_letter_ref": "EST/AL/45"})
        assert "no_mother_title" in [i["code"] for i in r["issues"]]

    def test_no_layout_or_allocation(self):
        r = estate_pack.analyze_estate_pack({"mother_title_ref": "X"})
        codes = [i["code"] for i in r["issues"]]
        assert "no_layout_approval" in codes
        assert "no_allocation_letter" in codes

    def test_penalty_cap(self):
        r = estate_pack.analyze_estate_pack({
            "layout_approval": False, "allocation_letter": False,
            "developer_registered": False})
        assert r["score_penalty"] <= 60


# ---------------------------------------------------------- survey plan ---

class TestSurveyPlan:
    def test_missing_unavailable(self):
        r = survey_plan.analyze_survey_plan(None)
        assert r["status"] == "unavailable"
        assert r["issues"][0]["code"] == "no_survey"

    def test_authentic(self):
        r = survey_plan.analyze_survey_plan({
            "signed": True, "photocopied": False,
            "surveyor_name": "Surv. Ade", "surveyor_registered": True,
            "coordinates": PARCEL}, parcel_beacons=PARCEL)
        assert r["status"] == "authentic"

    def test_unsigned_photocopied(self):
        r = survey_plan.analyze_survey_plan(
            {"signed": False, "photocopied": True})
        codes = [i["code"] for i in r["issues"]]
        assert "unsigned_survey" in codes and "photocopied_survey" in codes

    def test_unregistered_surveyor(self):
        r = survey_plan.analyze_survey_plan({
            "signed": True, "surveyor_name": "Surv. X",
            "surveyor_registered": False})
        assert "unregistered_surveyor" in [i["code"] for i in r["issues"]]

    def test_plot_mismatch(self):
        r = survey_plan.analyze_survey_plan(
            {"signed": True, "coordinates": OTHER_PLOT},
            parcel_beacons=PARCEL)
        assert "survey_plot_mismatch" in [i["code"] for i in r["issues"]]


# -------------------------------------------------------- payment terms ---

class TestPaymentTerms:
    def test_missing_unavailable(self):
        r = payment_terms.analyze_payment_terms(None)
        assert r["status"] == "unavailable"

    def test_safe_bank_transfer(self):
        r = payment_terms.analyze_payment_terms({
            "method": "bank_transfer", "payee_name": "Mr B",
            "title_holder_name": "Mr B", "deed_receipt_same_day": True})
        assert r["status"] == "safe"

    def test_cash(self):
        r = payment_terms.analyze_payment_terms({"method": "cash"})
        assert "cash_payment" in [i["code"] for i in r["issues"]]

    def test_third_party_account(self):
        r = payment_terms.analyze_payment_terms({"method": "third_party"})
        assert "third_party_account" in [i["code"] for i in r["issues"]]

    def test_payee_mismatch(self):
        r = payment_terms.analyze_payment_terms({
            "method": "bank_transfer", "payee_name": "Agent C",
            "title_holder_name": "Mr B"})
        assert "payee_mismatch" in [i["code"] for i in r["issues"]]

    def test_urgency_pressure_alias(self):
        r = payment_terms.analyze_payment_terms(
            {"method": "bank_transfer", "pressure_to_pay": True})
        assert "urgency_pressure" in [i["code"] for i in r["issues"]]


# ------------------------------------------------------ seller identity ---

class TestSellerIdentity:
    def test_missing_unavailable(self):
        r = seller_identity.analyze_seller_identity(None)
        assert r["status"] == "unavailable"
        assert r["issues"][0]["code"] == "no_id"

    def test_verified(self):
        r = seller_identity.analyze_seller_identity({
            "id_type": "nin", "id_name": "Mr B",
            "title_holder_name": "Mr B", "id_verified": True,
            "receipt_provided": True})
        assert r["status"] == "verified"

    def test_name_mismatch(self):
        r = seller_identity.analyze_seller_identity({
            "id_name": "Mr X", "title_holder_name": "Mr B"})
        assert "id_name_mismatch" in [i["code"] for i in r["issues"]]

    def test_unverified_and_no_receipt(self):
        r = seller_identity.analyze_seller_identity({
            "id_name": "Mr B", "title_holder_name": "Mr B",
            "id_verified": False, "receipt_provided": False})
        codes = [i["code"] for i in r["issues"]]
        assert "id_not_verified" in codes and "no_receipt" in codes


# ------------------------------------------------------------ red flags ---

class TestRedFlags:
    def test_missing_unavailable(self):
        r = red_flags.analyze_red_flags(None)
        assert r["status"] == "unavailable"

    def test_clean(self):
        r = red_flags.analyze_red_flags({"title_coming": False})
        assert r["status"] == "clean"

    def test_title_coming(self):
        r = red_flags.analyze_red_flags({"title_coming": True})
        assert "title_coming" in [i["code"] for i in r["issues"]]

    def test_excision_after_payment(self):
        r = red_flags.analyze_red_flags({"excision_after_payment": True})
        assert "excision_after_payment" in [i["code"] for i in r["issues"]]

    def test_consent_denial_and_survey_only(self):
        r = red_flags.analyze_red_flags({
            "consent_not_needed_claim": True, "only_survey_receipt": True})
        codes = [i["code"] for i in r["issues"]]
        assert "consent_denial_claim" in codes
        assert "docs_only_survey_receipt" in codes

    def test_verification_refused_highest(self):
        r = red_flags.analyze_red_flags({"verification_refused": True})
        assert r["issues"][0]["penalty"] == 35

    def test_penalty_cap(self):
        r = red_flags.analyze_red_flags({k: True for k in (
            "title_coming", "excision_after_payment",
            "consent_not_needed_claim", "only_survey_receipt",
            "unsigned_docs", "verification_refused")})
        assert r["score_penalty"] <= 60


# --------------------------------------------------- blue book metadata ---

class TestBlueBookProvenance:
    def test_pre_blue_book_flagged(self):
        r = perfection_costs.estimate_perfection_costs(
            assessed_value_ngn=100_000_000, assessment_date="2026-04-01")
        assert r["provenance"]["assessment_pre_blue_book"] is True
        assert any("BEFORE the Blue Book" in a for a in r["advisories"])

    def test_post_blue_book_clean(self):
        r = perfection_costs.estimate_perfection_costs(
            assessed_value_ngn=100_000_000, assessment_date="2026-06-01")
        assert r["provenance"]["assessment_pre_blue_book"] is False
        assert r["provenance"]["blue_book_effective_date"] == "2026-05-01"


# ------------------------------------------------------------- endpoint ---

def _clean_pack():
    """Everything verified — deal gate proceeds."""
    return {
        "title_records": [
            {"owner_name": "Chief A",
             "transfer_type": "certificate_of_occupancy"},
            {"owner_name": "Mr B", "from_name": "Chief A",
             "transfer_type": "assignment", "has_governor_consent": True}],
        "seller_name": "Mr B",
        "beacons": PARCEL,
        "overlays": [],
        "asking_price_ngn": 40_000_000, "area": "sangotedo_abijo_gra",
        "assessed_value_ngn": 40_000_000,
        "encumbrance_search": {"records": [], "search_date": "2026-12-01"},
        "estate_pack": {"mother_title_ref": "LAG/CofO/1",
                        "mother_title_verified": True,
                        "layout_approval_ref": "MPP/1",
                        "allocation_letter_ref": "AL/1"},
        "survey_plan": {"signed": True, "photocopied": False,
                        "surveyor_registered": True, "coordinates": PARCEL},
        "payment_terms": {"method": "bank_transfer", "payee_name": "Mr B",
                          "title_holder_name": "Mr B",
                          "deed_receipt_same_day": True},
        "seller_identity": {"id_type": "nin", "id_name": "Mr B",
                            "title_holder_name": "Mr B",
                            "id_verified": True, "receipt_provided": True},
        "red_flags": {"title_coming": False},
    }


def _scam_pack():
    """Checklist scam composite: search skipped, cash to a third party,
    'title is coming', committed overlay, encumbered, unsigned survey."""
    return {
        "title_records": [{"owner_name": "Unknown",
                           "transfer_type": "excision",
                           "gazette_status": "in_process"}],
        "seller_name": "Agent C",
        "beacons": PARCEL,
        "overlays": [{"type": "acquisition",
                      "polygon": [[6.4, 3.3], [6.5, 3.3], [6.5, 3.4],
                                  [6.4, 3.4]], "name": "committed"}],
        "encumbrance_search": {"records": [
            {"type": "litigation", "status": "active"}]},
        "survey_plan": {"signed": False, "photocopied": True,
                        "coordinates": OTHER_PLOT},
        "payment_terms": {"method": "third_party",
                          "urgency_pressure": True},
        "red_flags": {"title_coming": True,
                      "consent_not_needed_claim": True},
    }


class TestEndpoint:
    def setup_method(self):
        self.client = TestClient(create_app())

    def test_clean_pack_proceeds(self):
        r = self.client.post("/api/v1/lagos/title-check", json=_clean_pack())
        assert r.status_code == 200
        body = r.json()
        assert body["deal_gate"]["status"] == "proceed"
        assert body["verdict"] == body["band"] == "clear"
        assert body["risk_score"] == 0

    def test_scam_pack_blocked_and_high_risk(self):
        r = self.client.post("/api/v1/lagos/title-check", json=_scam_pack())
        assert r.status_code == 200
        body = r.json()
        assert body["verdict"] == "blocked"
        assert body["deal_gate"]["status"] == "blocked"
        assert body["band"] == "high_risk"
        codes = [f["code"] for f in body["factors"]]
        for expected in ("title_ladder", "chart_committed", "encumbrances",
                         "survey_plan", "payment_terms", "red_flags"):
            assert expected in codes

    def test_empty_pack_blocked_by_gate(self):
        r = self.client.post("/api/v1/lagos/title-check", json={})
        assert r.status_code == 200
        body = r.json()
        assert body["verdict"] == "blocked"
        blocker_codes = [b["code"] for b in body["deal_gate"]["blockers"]]
        assert "search_unverified" in blocker_codes
        assert "charting_unverified" in blocker_codes
        for lane in ("encumbrances", "estate_pack", "survey_plan",
                     "payment_terms", "seller_identity", "red_flags"):
            assert body["signals"][lane]["status"] == "unavailable"

    def test_gate_blocks_despite_low_score(self):
        """Low numeric score, but no search -> still blocked (deal rule)."""
        pack = _clean_pack()
        del pack["encumbrance_search"]
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        assert body["verdict"] == "blocked"
        assert body["risk_score"] < 50
        assert any(b["code"] == "search_unverified"
                   for b in body["deal_gate"]["blockers"])

    def test_standalone_estate_not_applicable(self):
        pack = _clean_pack()
        pack["is_estate"] = False
        del pack["estate_pack"]
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        assert body["signals"]["estate_pack"]["status"] == "not_applicable"
        assert body["verdict"] != "blocked"

    def test_pre_blue_book_assessment_propagates(self):
        pack = _clean_pack()
        pack["assessment_date"] = "2026-04-01"
        r = self.client.post("/api/v1/lagos/title-check", json=pack)
        body = r.json()
        prov = body["signals"]["perfection_estimate"]["provenance"]
        assert prov["assessment_pre_blue_book"] is True
