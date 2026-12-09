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
    "pack_unavailable": 15,
}


def _s(value: Any) -> str:
    return str(value or "").strip()


def analyze_estate_pack(pack: Optional[dict[str, Any]],
                        is_estate: bool = True) -> dict[str, Any]:
    """Analyze the developer's estate pack. None + is_estate -> unavailable.

    is_estate=False means the parcel is a standalone (non-estate) purchase;
    the lane then reports not_applicable rather than unavailable.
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

    if pack.get("developer_registered") is False:
        issue("developer_unverified",
              "developer registration not confirmed (CAC) — counterparty "
              "identity unverified")

    penalty = min(sum(i["penalty"] for i in issues), 60)
    return {"status": "complete" if not issues else "defective",
            "plot_number": _s(pack.get("plot_number")) or None,
            "developer_name": _s(pack.get("developer_name")) or None,
            "issues": issues,
            "score_penalty": penalty}
