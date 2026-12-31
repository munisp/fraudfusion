"""Estate / developer pack analysis (Round 31, checklist gap 3).

Buying inside an estate shifts the question from "does THIS plot have
title" to "does the ESTATE have title, and is THIS plot validly allocated
within it". The checklist requires three artefacts from the developer:

  mother title    — the estate-wide root title (C of O / gazetted excision)
                    from which individual allocations derive
  layout approval — the approved estate layout from the Ministry of
                    Physical Planning; selling plots outside an approved
                    layout is illegality, not a paperwork gap
  allocation letter — ties THIS plot number to THIS buyer under the mother
                    title; without it the buyer holds nothing enforceable

Plus developer verification (CAC registration / known developer record).

Each pack record may carry:
  mother_title_ref     (str) — reference / file number of the mother title
  mother_title_verified(bool) — confirmed at the Lands Bureau
  layout_approval_ref  (str) — approval reference
  layout_approval      (bool | None)
  allocation_letter_ref(str)
  allocation_letter    (bool | None)
  plot_number          (str) — allocated plot identifier
  developer_name       (str)
  developer_registered (bool | None) — CAC registration confirmed

Issues:
  no_mother_title       30 — developer cannot produce the estate mother title
  mother_title_unverified 20 — mother title produced but not verified at the
                               Lands Bureau
  no_layout_approval    25 — no approved layout; plots may sit on
                             unapproved / committed land
  no_allocation_letter  20 — no allocation letter for this specific plot
  developer_unverified  15 — developer registration not confirmed
  pack_unavailable      15 — buying in an estate but NO pack supplied

Cap 60. `None` pack -> unavailable (estate context unknown is NOT clean).
"""

from __future__ import annotations

from typing import Any, Optional

_PENALTIES = {
    "no_mother_title": 30,
    "mother_title_unverified": 20,
    "no_layout_approval": 25,
    "no_allocation_letter": 20,
    "developer_unverified": 15,
    "developer_not_found": 35,
    "developer_name_mismatch": 25,
    "developer_inactive": 30,
    "pack_unavailable": 15,
}


def _s(value: Any) -> str:
    return str(value or "").strip()


def _apply_cac_result(issues: list[dict[str, Any]],
                      cac_result: Optional[dict[str, Any]]) -> None:
    """Round 33 (W3): fold a live CAC lookup into the lane.

    found (+name match) clears developer_unverified; not_found / inactive /
    name_mismatch are hard findings; unavailable keeps the manual penalty
    WITH the reason.
    """
    if not cac_result:
        return
    status = cac_result.get("status")

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail, "penalty": _PENALTIES[code]})

    if status == "found" and not cac_result.get("name_mismatch"):
        return  # CAC-confirmed
    if status == "found" and cac_result.get("name_mismatch"):
        issue("developer_name_mismatch", cac_result.get("reason", ""))
    elif status == "inactive":
        issue("developer_inactive",
              cac_result.get("reason") or
              "CAC records the developer as inactive — a struck-off or "
              "dormant company cannot validly allocate land")
    elif status == "not_found":
        issue("developer_not_found",
              "RC number not found in the CAC registry — the 'developer' "
              "may not be a registered company at all")
    else:  # unavailable
        issue("developer_unverified",
              f"CAC verification unavailable: {cac_result.get('reason', status)}")


def analyze_estate_pack(pack: Optional[dict[str, Any]],
                        is_estate: bool = True,
                        cac_result: Optional[dict[str, Any]] = None,
                        ) -> dict[str, Any]:
    """Analyze the developer's estate pack. None + is_estate -> unavailable.

    is_estate=False means the parcel is a standalone (non-estate) purchase;
    the lane then reports not_applicable rather than unavailable.

    cac_result (Round 33, W3): live CAC registry result from
    identity_adapters.verify_developer(); takes precedence over the
    caller-fed developer_registered boolean.
    """
    if pack is None:
        if not is_estate:
            return {"status": "not_applicable",
                    "reason": "parcel is a standalone purchase, not an "
                              "estate allocation", "issues": [],
                    "score_penalty": 0}
        return {"status": "unavailable",
                "reason": "estate purchase but no developer pack supplied — "
                          "mother title, layout approval, and allocation "
                          "letter are unevidenced",
                "issues": [{"code": "pack_unavailable",
                            "detail": "developer pack not supplied for an "
                                      "estate allocation",
                            "penalty": _PENALTIES["pack_unavailable"]}],
                "score_penalty": _PENALTIES["pack_unavailable"]}

    issues: list[dict[str, Any]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail, "penalty": _PENALTIES[code]})

    if not _s(pack.get("mother_title_ref")):
        issue("no_mother_title",
              "developer produced no mother title for the estate — "
              "individual allocations may derive from nothing")
    elif pack.get("mother_title_verified") is False:
        issue("mother_title_unverified",
              "mother title produced but NOT verified at the Lands Bureau — "
              "confirm it is genuine and unencumbered")

    if pack.get("layout_approval") is False or not _s(pack.get("layout_approval_ref")):
        issue("no_layout_approval",
              "no approved estate layout — plots may sit on unapproved or "
              "government-committed land")

    if pack.get("allocation_letter") is False or not _s(pack.get("allocation_letter_ref")):
        issue("no_allocation_letter",
              "no allocation letter tying this plot to the buyer — the "
              "buyer's claim to THIS plot is undocumented")

    if pack.get("developer_registered") is False and not cac_result:
        issue("developer_unverified",
              "developer registration not confirmed (CAC) — counterparty "
              "identity unverified")
    _apply_cac_result(issues, cac_result)

    penalty = min(sum(i["penalty"] for i in issues), 60)
    out: dict[str, Any] = {"status": "complete" if not issues else "defective",
                           "plot_number": _s(pack.get("plot_number")) or None,
                           "developer_name": _s(pack.get("developer_name")) or None,
                           "issues": issues,
                           "score_penalty": penalty}
    if cac_result:
        out["cac_verification"] = {
            "status": cac_result.get("status"),
            "adapter": cac_result.get("adapter"),
            "source": cac_result.get("source"),
            "company": cac_result.get("company"),
        }
    return out
