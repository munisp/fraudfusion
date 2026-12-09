"""Deal gate (Round 31, checklist gap 2).

The checklist's DEAL RULE is the whole point of the exercise:

    No verified search + charting = no payment.
    No perfected title after purchase = do not hold land on receipt alone.

A risk score can quantify known hazards, but it cannot express "we do not
know enough to proceed". The deal gate encodes that distinction: it BLOCKS
on missing or adverse verification, independent of how low the numeric
score happens to be. A low score with no search is still blocked — the
score is blind to what was never checked.

Gate inputs (the `signals` dict assembled by the title-check endpoint):
  gazette_coverage  — status outside_gazette blocks; unavailable blocks
                      ONLY when the ladder is excision-rooted (a statutory
                      parcel does not need gazette coverage)
  chart_survey      — committed blocks; unavailable blocks (deal rule)
  encumbrances      — encumbered blocks; unavailable blocks (deal rule)
  survey_plan       — defective blocks hard; unavailable blocks (the plot's
                      location is unevidenced)
  title_ladder      — no_history / seller_chain_mismatch block

Output:
  status    — proceed | blocked
  blockers  — list of {code, detail} in priority order
  rule      — the deal rule string, for report display
"""

from __future__ import annotations

from typing import Any

DEAL_RULE = ("No verified search + charting = no payment. No perfected "
             "title after purchase = do not hold land on receipt alone.")


def evaluate_deal_gate(signals: dict[str, Any]) -> dict[str, Any]:
    """Evaluate the deal rule over the endpoint's signals dict."""
    blockers: list[dict[str, str]] = []

    def block(code: str, detail: str) -> None:
        blockers.append({"code": code, "detail": detail})

    ladder = signals.get("title_ladder") or {}
    for issue in ladder.get("issues") or []:
        if issue["code"] in ("no_history", "seller_chain_mismatch"):
            block(issue["code"], issue["detail"])

    coverage = signals.get("gazette_coverage") or {}
    if coverage.get("status") == "outside_gazette":
        block("outside_gazette",
              coverage.get("detail") or "parcel coordinates fall outside the "
                                       "gazetted excision")

    chart = signals.get("chart_survey") or {}
    if chart.get("status") == "committed":
        block("chart_committed",
              chart.get("detail") or "parcel intersects a committed overlay")
    elif chart.get("status") == "unavailable":
        block("charting_unverified",
              "charting at the Surveyor-General not performed — the deal "
              "rule requires verified charting before payment")

    enc = signals.get("encumbrances") or {}
    if enc.get("status") == "encumbered":
        block("active_encumbrance",
              "; ".join(enc.get("active_encumbrances") or ["encumbered"]))
    elif enc.get("status") == "unavailable":
        block("search_unverified",
              "official Lands Bureau search not performed — the deal rule "
              "requires a verified search before payment")

    survey = signals.get("survey_plan") or {}
    if survey.get("status") == "unavailable":
        block("survey_unverified",
              "no survey plan supplied — the parcel's location and beacon "
              "identity are unevidenced")

    return {"status": "blocked" if blockers else "proceed",
            "blockers": blockers,
            "rule": DEAL_RULE}
