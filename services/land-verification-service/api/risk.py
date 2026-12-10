"""Explainable composite risk scoring (Round 13, feature 6).

Every signal the land module records contributes a weighted penalty to a
0-100 risk score, with each factor reported so a reviewer (or a partner's
underwriting UI) can see exactly WHY a parcel scores as it does. The band
maps to the existing verdict vocabulary:

    0-19  clear      20-49  caution      50+  high_risk
    registry unreachable -> unavailable (score omitted)

Weights are deliberate: proven facts about the ground (registry mismatch,
overlap conflicts, uncompensated revocation) outweigh process gaps (consent
outstanding, young notice period).
"""

from __future__ import annotations

from typing import Any

WEIGHTS: dict[str, int] = {
    "owner_mismatch": 45,
    "geospatial_overlap": 40,
    "uncompensated_revocation": 40,
    "multiple_claimants": 35,
    "registry_not_found": 30,
    "objection_open": 25,
    "serial_seller": 25,
    "open_dispute": 15,
    "sla_breached": 10,
    "consent_incomplete": 15,
    "notice_period_active": 10,
    "title_chain": 0,  # penalty supplied by title_chain.analyze (0-60)
    "title_ladder": 0,  # penalty supplied by title_ladder.analyze (0-70)
    "chart_committed": 45,  # parcel intersects a committed overlay
    "price_vs_benchmark": 0,  # penalty supplied by price_benchmarks (0-25)
    "field_report": 0,  # penalty supplied by field_report.analyze (0-60)
    # Round 31 (buyer-checklist lanes; penalties supplied by each module)
    "encumbrances": 0,  # penalty supplied by encumbrances.analyze (0-70)
    "estate_pack": 0,  # penalty supplied by estate_pack.analyze (0-60)
    "survey_plan": 0,  # penalty supplied by survey_plan.analyze (0-60)
    "payment_terms": 0,  # penalty supplied by payment_terms.analyze (0-60)
    "seller_identity": 0,  # penalty supplied by seller_identity (0-50)
    "red_flags": 0,  # penalty supplied by red_flags.analyze (0-60)
    # Round 32 (state profiles)
    "ground_rent": 0,  # penalty supplied by ground_rent.analyze (0-50, FCT)
}

BANDS = ((50, "high_risk"), (20, "caution"), (0, "clear"))


def score_factors(factors: list[dict[str, Any]]) -> dict[str, Any]:
    """factors: [{code, penalty?, detail}] — penalty defaults to WEIGHTS[code]."""
    total = 0
    out = []
    for f in factors:
        penalty = f.get("penalty", WEIGHTS.get(f["code"], 10))
        total += penalty
        out.append({"code": f["code"], "penalty": penalty, "detail": f.get("detail", "")})
    total = min(total, 100)
    band = next(label for threshold, label in BANDS if total >= threshold)
    return {"risk_score": total, "band": band, "factors": out}
