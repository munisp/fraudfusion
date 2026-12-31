"""Structured site-inspection / omo-onile field signals (Round 30).

The playbook's ground-truth layer: "Omo-onile disputes rarely show up on
paper." A paper-perfect pack can still sit under a family claim, a pending
case, or a hostile local structure. This module turns the site-inspection
report from a pass-through into a data-producing check.

Accepted report fields (all optional; absence is reported, never assumed):
  neighbour_interviews       int    — households interviewed (>=1 expected)
  baale_attestation          bool   — family/baale confirmed the sale chain
  weekday_visit              bool
  weekend_visit              bool   — visit on BOTH a weekday and a weekend
  beacon_match               bool   — beacons on ground match the survey
  gps_self_taken             bool   — inspector took GPS coordinates directly
  omo_onile_claim            bool   — any omo-onile / local-structure claim
  family_dispute_reported    bool   — family dispute or pending case heard
  road_infrastructure        str    — "none" | "partial" | "present"
  estate_layout_approval     bool   — developer's layout approval sighted

Hard signals (penalty): an active omo-onile/family claim or a beacon
mismatch is a fundamental defect — paper cannot cure it.
Coverage signals (small penalty / advisory): skipped ground-truthing weakens
the whole inspection.
Advisory (no penalty): "no road/fence/layout -> price it as bush, not as an
estate".
"""

from __future__ import annotations

from typing import Any, Optional

_PENALTIES = {
    "omo_onile_claim": 30,
    "family_dispute_reported": 25,
    "beacon_mismatch": 25,
    "no_neighbour_interviews": 10,
    "no_baale_attestation": 10,
    "single_visit_only": 5,
    "gps_not_self_taken": 5,
}


def analyze_field_report(report: dict[str, Any],
                         aliases: Optional[dict[str, str]] = None) -> dict[str, Any]:
    """Analyze a structured site-inspection report. Never raises; every
    missing input is surfaced as unavailable coverage, not assumed clean.

    aliases (Round 32): regional vocabulary mapped onto canonical signals,
    e.g. Oyo's documented "land_grabbing" pattern -> omo_onile_claim.
    Aliases score through the SAME canonical code — the regional name is
    preserved in the detail string.
    """
    report = dict(report)
    alias_fired: dict[str, str] = {}
    for alias_key, canonical in (aliases or {}).items():
        if alias_key == canonical:
            continue
        if report.get(alias_key) is True and report.get(canonical) is not True:
            report[canonical] = True
            alias_fired[canonical] = alias_key

    factors: list[dict[str, Any]] = []
    advisories: list[str] = []
    unavailable: list[str] = []

    def penalize(code: str, detail: str) -> None:
        factors.append({"code": code, "detail": detail,
                        "penalty": _PENALTIES[code]})

    # ---- hard signals -------------------------------------------------------
    if report.get("omo_onile_claim") is True:
        alias_note = (f" (reported as '{alias_fired['omo_onile_claim']}')"
                      if "omo_onile_claim" in alias_fired else "")
        penalize("omo_onile_claim",
                 "an omo-onile / local-structure claim was encountered on "
                 f"site{alias_note} — disputes like this rarely show up on "
                 "paper; do not rely on documents alone")
    elif report.get("omo_onile_claim") is None:
        unavailable.append("omo_onile_claim")

    if report.get("family_dispute_reported") is True:
        penalize("family_dispute_reported",
                 "a family dispute or pending case was reported on site")
    elif report.get("family_dispute_reported") is None:
        unavailable.append("family_dispute_reported")

    beacon = report.get("beacon_match")
    if beacon is False:
        penalize("beacon_mismatch",
                 "beacons on the ground do NOT match the survey plan — the "
                 "survey does not describe this land")
    elif beacon is None:
        unavailable.append("beacon_match")

    # ---- coverage signals ----------------------------------------------------
    interviews = report.get("neighbour_interviews")
    if isinstance(interviews, (int, float)) and interviews < 1:
        penalize("no_neighbour_interviews",
                 "no neighbour interviews — ground-truthing skipped")
    elif interviews is None:
        unavailable.append("neighbour_interviews")

    baale = report.get("baale_attestation")
    if baale is False:
        penalize("no_baale_attestation",
                 "the family/baale did not attest the sale chain")
    elif baale is None:
        unavailable.append("baale_attestation")

    weekday = report.get("weekday_visit")
    weekend = report.get("weekend_visit")
    if weekday is not None and weekend is not None and not (weekday and weekend):
        penalize("single_visit_only",
                 "site visited once only — the playbook requires BOTH a "
                 "weekday and a weekend visit (claims surface differently)")

    gps = report.get("gps_self_taken")
    if gps is False:
        penalize("gps_not_self_taken",
                 "inspector did not take GPS coordinates directly — beacon "
                 "positions rest on the seller's claim")
    elif gps is None:
        unavailable.append("gps_self_taken")

    # ---- advisories ----------------------------------------------------------
    road = str(report.get("road_infrastructure") or "").strip().lower()
    if road == "none":
        advisories.append("no road, fence, or layout on ground — price the "
                          "plot as bush, not as an estate")
    if report.get("estate_layout_approval") is False:
        advisories.append("developer could not show layout approval for the "
                          "estate — treat estate-grade pricing as unsupported")
    if report.get("estate_layout_approval") is None:
        unavailable.append("estate_layout_approval")

    penalty = min(sum(f["penalty"] for f in factors), 60)
    return {
        "factors": factors,
        "advisories": advisories,
        "unavailable_inputs": unavailable,
        "score_penalty": penalty,
    }
