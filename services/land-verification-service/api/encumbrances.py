"""Encumbrance-search lane (Round 31, checklist gap 1).

The Lands Bureau official search (Alausa, tariff ~N3,750) answers the
question the title documents CANNOT: what claims sit on the title right
now? A clean C of O with a subsisting mortgage, caveat, charge, or court
case is NOT clean. This module models the search result so the verdict
reflects encumbrances actually found — and says `unavailable` when no
search was run, because "no search" is not "no encumbrance".

Each search record may carry:
  type        — mortgage | caveat | charge | litigation | lien
  status      — active | discharged | vacated | settled
  detail      — free text (lender / case ref / court)
  search_date — ISO date the search was performed
  registry    — e.g. "lands_bureau_alausa"

Issues (penalties feed api/risk.py via the caller):
  active_mortgage      35 — subsisting mortgage on the title
  caveat_registered    30 — caveat forbidding dealings
  charge_registered    30 — registered charge / lien
  litigation_active    40 — active court case over the parcel/title
  search_outdated      15 — search older than SEARCH_STALE_DAYS; the
                          register may have changed since
  no_search            25 — NO search result supplied at all (the deal
                          gate blocks on this separately)

Cap 70. Pure functions; never raises on partial data.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

SEARCH_STALE_DAYS = int(os.getenv("LAND_SEARCH_STALE_DAYS", "90"))

_PENALTIES = {
    "active_mortgage": 35,
    "caveat_registered": 30,
    "charge_registered": 30,
    "litigation_active": 40,
    "search_outdated": 15,
    "no_search": 25,
}

_ACTIVE_STATUSES = {"active", "subsisting", "pending", "live"}
_TYPE_CODES = {
    "mortgage": "active_mortgage",
    "caveat": "caveat_registered",
    "charge": "charge_registered",
    "lien": "charge_registered",
    "litigation": "litigation_active",
    "court_case": "litigation_active",
}


def _s(value: Any) -> str:
    return str(value or "").strip().lower()


def _parse_date(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).replace(tzinfo=None)
    except (TypeError, ValueError):
        return None


def analyze_encumbrances(search: dict[str, Any] | None) -> dict[str, Any]:
    """Analyze an official-search result. `None` -> unavailable (no search)."""
    if search is None:
        return {"status": "unavailable",
                "reason": "no official Lands Bureau search result supplied — "
                          "the register has NOT been checked for mortgage, "
                          "caveat, charge, or litigation",
                "issues": [{"code": "no_search",
                            "detail": "official search not performed",
                            "penalty": _PENALTIES["no_search"]}],
                "score_penalty": _PENALTIES["no_search"]}

    issues: list[dict[str, Any]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail, "penalty": _PENALTIES[code]})

    active: list[str] = []
    for rec in search.get("records") or []:
        rtype = _s(rec.get("type"))
        status = _s(rec.get("status")) or "active"
        code = _TYPE_CODES.get(rtype)
        if code and status in _ACTIVE_STATUSES:
            detail = str(rec.get("detail") or rtype).strip()
            issue(code, f"active {rtype} on the title: {detail}")
            active.append(rtype)

    search_dt = _parse_date(search.get("search_date"))
    if search_dt is not None:
        age_days = (datetime.utcnow() - search_dt).days
        if age_days > SEARCH_STALE_DAYS:
            issue("search_outdated",
                  f"search is {age_days} days old (>{SEARCH_STALE_DAYS}) — "
                  "re-run at the Lands Bureau; the register may have changed")

    status = "encumbered" if active else "clean"
    penalty = min(sum(i["penalty"] for i in issues), 70)
    return {"status": status,
            "active_encumbrances": active,
            "search_date": search.get("search_date"),
            "issues": issues,
            "score_penalty": penalty}
