"""Survey-plan authenticity lane (Round 31, checklist gap 4).

The survey plan proves WHERE the land is — and is the most-abused document
in Lagos land fraud: unsigned plans, photocopies, "surveyors" who are not
registered, and beacon coordinates that describe a DIFFERENT plot than the
one physically shown to the buyer. The checklist flags unsigned /
photocopied surveys as walk-away red flags; this module models that.

Each record may carry:
  signed               (bool | None) — signed by the surveyor
  photocopied          (bool | None) — photocopy rather than original
  surveyor_name        (str)
  surveyor_registered  (bool | None) — registered with SURCON
  survey_plan_ref      (str) — plan number
  beacon_numbers       (list[str])   — beacon IDs on the plan
  coordinates          (list[[lat, lon]]) — plan polygon
  beacon_count         (int | None)

Optional cross-check: parcel_beacons (the plot being sold) are compared
with the plan's coordinates — a mismatch means the plan belongs to a
different plot.

Issues:
  unsigned_survey        25 — unsigned plan is not evidence
  photocopied_survey     20 — photocopy; originals can be demanded
  unregistered_surveyor  25 — surveyor not verifiably SURCON-registered
  survey_plot_mismatch   30 — plan coordinates do not match the parcel
  no_survey              20 — no survey plan supplied at all

Cap 60. None -> unavailable.
"""

from __future__ import annotations

from typing import Any, Optional

from api import geospatial

_PENALTIES = {
    "unsigned_survey": 25,
    "photocopied_survey": 20,
    "unregistered_surveyor": 25,
    "survey_plot_mismatch": 30,
    "no_survey": 20,
}


def _poly(value: Any) -> Optional[list[list[float]]]:
    """Normalize a beacon/coordinate container to a polygon list, or None."""
    if value is None:
        return None
    if isinstance(value, str):
        return geospatial.parse_beacons(value)
    try:
        return [[float(p[0]), float(p[1])] for p in value]
    except (TypeError, ValueError, IndexError):
        return None


def analyze_survey_plan(plan: Optional[dict[str, Any]],
                        parcel_beacons: Any = None) -> dict[str, Any]:
    """Analyze the seller's survey plan. None -> unavailable."""
    if plan is None:
        return {"status": "unavailable",
                "reason": "no survey plan supplied — location and beacon "
                          "identity of the parcel are unevidenced",
                "issues": [{"code": "no_survey",
                            "detail": "survey plan not supplied",
                            "penalty": _PENALTIES["no_survey"]}],
                "score_penalty": _PENALTIES["no_survey"]}

    issues: list[dict[str, Any]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail, "penalty": _PENALTIES[code]})

    if plan.get("signed") is False:
        issue("unsigned_survey",
              "survey plan is unsigned — an unsigned plan is not admissible "
              "evidence and is a classic walk-away red flag")
    if plan.get("photocopied") is True:
        issue("photocopied_survey",
              "only a photocopy of the survey plan was produced — demand "
              "the original with the surveyor's seal")
    if plan.get("surveyor_registered") is False:
        issue("unregistered_surveyor",
              f"surveyor '{str(plan.get('surveyor_name') or 'unknown')}' is "
              "NOT verifiably registered — check SURCON membership before "
              "relying on the plan")

    plan_poly = _poly(plan.get("coordinates"))
    parcel_poly = _poly(parcel_beacons)
    if plan_poly and parcel_poly:
        def close(a: Any, b: Any, tol: float = 1e-6) -> bool:
            return abs(float(a[0]) - float(b[0])) <= tol and \
                   abs(float(a[1]) - float(b[1])) <= tol
        if len(plan_poly) != len(parcel_poly) or not all(
                close(a, b) for a, b in zip(plan_poly, parcel_poly)):
            issue("survey_plot_mismatch",
                  "survey-plan coordinates do NOT match the parcel being "
                  "sold — the plan may belong to a different plot")

    penalty = min(sum(i["penalty"] for i in issues), 60)
    return {"status": "authentic" if not issues else "defective",
            "survey_plan_ref": plan.get("survey_plan_ref"),
            "surveyor_name": plan.get("surveyor_name"),
            "issues": issues,
            "score_penalty": penalty}
