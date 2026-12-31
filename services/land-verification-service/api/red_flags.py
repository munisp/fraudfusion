"""Behavioral red-flag detector (Round 31, checklist gap 7).

The checklist's "PAUSE / WALK AWAY" flags are behavioral signals the
documents alone do not show — promises made verbally, pressure tactics,
and claims that contradict the law. Each is supplied as an explicit
boolean observation (from the buyer/agent/interview), not inferred from
free text — honest-input discipline, same as the field-report lane.

Flags (all optional booleans):
  title_coming                — "title is coming" — there is no title today
  excision_after_payment      — excision promised AFTER payment; excision is
                                never a post-payment promise
  consent_not_needed_claim    — "consent not needed" on a resale; false under
                                s.22 Land Use Act for statutory titles
  only_survey_receipt         — only survey + receipt offered as proof
  unsigned_docs               — unsigned or photocopied documents presented
  price_far_below_neighbours  — 30-50% below comparable plots for the same
                                title (cross-checks the price-benchmark lane)
  no_payment_before_verification_refused — seller refuses the deal rule

Issues (penalties):
  title_coming              30
  excision_after_payment    30
  consent_denial_claim      25
  docs_only_survey_receipt  25
  unsigned_docs_presented   20
  price_far_below           20 (advisory — the price lane scores the amount)
  verification_refused      35 — refusing verification IS the finding
  flags_unavailable         10 — no observations supplied

Cap 60. None -> unavailable.
"""

from __future__ import annotations

from typing import Any, Optional

_PENALTIES = {
    "title_coming": 30,
    "excision_after_payment": 30,
    "consent_denial_claim": 25,
    "docs_only_survey_receipt": 25,
    "unsigned_docs_presented": 20,
    "price_far_below": 20,
    "verification_refused": 35,
    "flags_unavailable": 10,
}

_FLAG_MAP = {
    "title_coming": ("title_coming",
                     "'title is coming' — there is no title today; a "
                     "promise is not a title"),
    "excision_after_payment": ("excision_after_payment",
                               "excision promised AFTER payment — excision is "
                               "never a post-payment promise"),
    "consent_not_needed_claim": ("consent_denial_claim",
                                 "'consent not needed' on a resale — false "
                                 "for statutory titles (s.22 Land Use Act)"),
    "only_survey_receipt": ("docs_only_survey_receipt",
                            "only survey + receipt offered — neither proves "
                            "ownership"),
    "unsigned_docs": ("unsigned_docs_presented",
                      "unsigned or photocopied documents presented — demand "
                      "originals"),
    "price_far_below_neighbours": ("price_far_below",
                                   "price 30-50% below comparable plots for "
                                   "the same title — price confirms the "
                                   "paperwork problem, it does not erase it"),
    "verification_refused": ("verification_refused",
                             "seller refuses search/charting before payment — "
                             "refusing verification IS the finding"),
}


def analyze_red_flags(flags: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Analyze observed behavioral red flags. None -> unavailable."""
    if flags is None:
        return {"status": "unavailable",
                "reason": "no behavioral red-flag observations supplied",
                "issues": [{"code": "flags_unavailable",
                            "detail": "red-flag observations not supplied",
                            "penalty": _PENALTIES["flags_unavailable"]}],
                "score_penalty": _PENALTIES["flags_unavailable"]}

    issues: list[dict[str, Any]] = []
    fired: list[str] = []
    for key, (code, detail) in _FLAG_MAP.items():
        if flags.get(key) is True:
            issues.append({"code": code, "detail": detail,
                           "penalty": _PENALTIES[code]})
            fired.append(code)

    penalty = min(sum(i["penalty"] for i in issues), 60)
    return {"status": "flagged" if issues else "clean",
            "flags_fired": fired,
            "issues": issues,
            "score_penalty": penalty}
