"""FCT ground-rent lane (Round 32).

Unpaid ground rent was the main driver of the 2025-26 FCT title-revocation
wave: the FCTA revoked titles (including high-profile ones) over ground-rent
arrears, some running for years. A buyer of an FCT title inherits the
arrears — and the revocation risk — with the land. This is a lane Lagos
does not need (Lagos land charges exist but have no comparable revocation
enforcement wave); the state profile enables it only where
`ground_rent_lane` is True.

Each record may carry:
  ground_rent_status   — paid | arrears | unknown
  arrears_years        (int | None) — years in arrears
  arrears_amount_ngn   (float | None)
  last_paid_year       (int | None)
  agis_confirmed       (bool | None) — status confirmed at AGIS

Issues:
  ground_rent_arrears     40 — title exposed to FCTA revocation
  ground_rent_unverified  15 — status not confirmed at AGIS; the 2025-26
                             wave makes assumption dangerous
  lane_not_applicable      0 — non-FCT state (status not_applicable)

Cap 50. None -> unavailable.
"""

from __future__ import annotations

from typing import Any, Optional

_PENALTIES = {
    "ground_rent_arrears": 40,
    "ground_rent_unverified": 15,
}


def analyze_ground_rent(record: Optional[dict[str, Any]],
                        applicable: bool = True) -> dict[str, Any]:
    """Analyze FCT ground-rent status. applicable=False -> not_applicable."""
    if not applicable:
        return {"status": "not_applicable",
                "reason": "ground-rent revocation is an FCT-specific "
                          "hazard; this lane is disabled for the selected "
                          "state", "issues": [], "score_penalty": 0}
    if record is None:
        return {"status": "unavailable",
                "reason": "ground-rent status not supplied — FCT titles "
                          "carry revocation exposure over unpaid ground "
                          "rent; confirm at AGIS before pricing",
                "issues": [{"code": "ground_rent_unverified",
                            "detail": "ground-rent status not checked",
                            "penalty": _PENALTIES["ground_rent_unverified"]}],
                "score_penalty": _PENALTIES["ground_rent_unverified"]}

    issues: list[dict[str, Any]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail, "penalty": _PENALTIES[code]})

    status = str(record.get("ground_rent_status") or "").strip().lower()
    if status == "arrears":
        years = record.get("arrears_years")
        amount = record.get("arrears_amount_ngn")
        bits = []
        if years:
            bits.append(f"{years} year(s)")
        if amount:
            bits.append(f"~₦{float(amount):,.0f}")
        issue("ground_rent_arrears",
              "ground rent in arrears" +
              (f" ({', '.join(bits)})" if bits else "") +
              " — unpaid ground rent was the main driver of the 2025-26 "
              "FCTA revocation wave; the buyer inherits the arrears AND "
              "the revocation exposure")
    elif status in ("unknown", "") or record.get("agis_confirmed") is False:
        issue("ground_rent_unverified",
              "ground-rent status not confirmed at AGIS — after the "
              "2025-26 revocation wave, assuming 'paid' is not safe")

    penalty = min(sum(i["penalty"] for i in issues), 50)
    return {"status": "clear" if not issues else ("arrears" if status == "arrears"
                                                  else "unverified"),
            "ground_rent_status": status or None,
            "issues": issues,
            "score_penalty": penalty}
