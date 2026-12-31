"""Payment-terms safety lane (Round 31, checklist gap 5).

The checklist's payment rules exist because payment rails are where Lagos
land fraud is completed: cash that cannot be traced, third-party accounts
that sever the payer from the title holder, and documents never delivered.
This is the land-side mirror of the platform's BEC detector
(change-of-account logic) — the structure of the scam is identical.

Each record may carry:
  method                  — bank_transfer | cash | third_party | crypto |
                            cheque
  payee_name              (str) — account holder receiving the funds
  title_holder_name       (str) — name on the title for comparison
  payee_matches_holder    (bool | None) — explicit caller confirmation
  deed_receipt_same_day   (bool | None) — deed + receipt delivered at payment
  urgency_pressure        (bool | None) — "pay today or lose it" tactics
  pressure_to_pay         — alias accepted for urgency_pressure

Issues:
  cash_payment           30 — untraceable; no recovery trail
  third_party_account    35 — paying someone OTHER than the named title
                              holder is the BEC pattern in land form
  payee_mismatch         35 — stated payee name does not match the title
                              holder
  no_same_day_docs       10 — paying without deed + receipt in hand the
                              same day
  urgency_pressure       20 — deadline pressure is a red flag, never a
                              reason to skip verification
  terms_unavailable      15 — payment terms not supplied

Cap 60. None -> unavailable.
"""

from __future__ import annotations

from typing import Any, Optional

_PENALTIES = {
    "cash_payment": 30,
    "third_party_account": 35,
    "payee_mismatch": 35,
    "no_same_day_docs": 10,
    "urgency_pressure": 20,
    "terms_unavailable": 15,
}


def _s(value: Any) -> str:
    return str(value or "").strip().lower()


def analyze_payment_terms(terms: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Analyze proposed payment terms. None -> unavailable."""
    if terms is None:
        return {"status": "unavailable",
                "reason": "payment terms not supplied — rail, payee, and "
                          "document delivery are unevidenced",
                "issues": [{"code": "terms_unavailable",
                            "detail": "payment terms not supplied",
                            "penalty": _PENALTIES["terms_unavailable"]}],
                "score_penalty": _PENALTIES["terms_unavailable"]}

    issues: list[dict[str, Any]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail, "penalty": _PENALTIES[code]})

    method = _s(terms.get("method"))
    if method == "cash":
        issue("cash_payment",
              "cash payment is untraceable — no bank trail, no recovery if "
              "the title fails")
    if method in ("third_party", "third-party", "thirdparty"):
        issue("third_party_account",
              "payment routed through a third-party account — the same "
              "change-of-account pattern as BEC fraud; pay the named title "
              "holder only")

    payee = _s(terms.get("payee_name"))
    holder = _s(terms.get("title_holder_name"))
    matches = terms.get("payee_matches_holder")
    if matches is False or (payee and holder and payee != holder):
        issue("payee_mismatch",
              f"payee '{payee or 'unknown'}' does not match the title holder "
              f"'{holder or 'unknown'}' — pay the named owner only, by "
              "bank transfer")

    if terms.get("deed_receipt_same_day") is False:
        issue("no_same_day_docs",
              "paying without deed of assignment and receipt delivered the "
              "same day — the seller then controls both the money and the "
              "paperwork")

    pressure = terms.get("urgency_pressure", terms.get("pressure_to_pay"))
    if pressure is True:
        issue("urgency_pressure",
              "'pay today or lose it' pressure — urgency is a red flag, "
              "never a reason to skip search and charting")

    penalty = min(sum(i["penalty"] for i in issues), 60)
    return {"status": "safe" if not issues else "unsafe",
            "method": method or None,
            "issues": issues,
            "score_penalty": penalty}
