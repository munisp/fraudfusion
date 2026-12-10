"""Seller identity verification lane (Round 31, checklist gap 6).

The checklist requires the seller's purchase receipt and a valid ID whose
name matches the title holder. The title-ladder lane already checks the
SELLER against the recorded chain; this lane checks the IDENTITY DOCUMENT
itself — because a name that matches the title means nothing if the person
holding it is not that person.

Each record may carry:
  id_type            — national_id | nin | bvn | passport | drivers_license
  id_name            (str) — name as shown on the ID
  title_holder_name  (str) — name on the title
  id_verified        (bool | None) — ID verified against issuer/NIN registry
  receipt_provided   (bool | None) — seller's original purchase receipt

Issues:
  id_name_mismatch   35 — name on the ID does not match the title holder
  id_not_verified    15 — ID presented but not verified against the issuer
  no_id              20 — no seller ID supplied at all
  no_receipt          10 — no original purchase receipt from the seller

Cap 50. None -> unavailable.
"""

from __future__ import annotations

from typing import Any, Optional

_PENALTIES = {
    "id_name_mismatch": 35,
    "id_not_verified": 15,
    "id_registry_mismatch": 35,
    "no_id": 20,
    "no_receipt": 10,
}


def _s(value: Any) -> str:
    return str(value or "").strip().lower()


def _apply_registry_result(issues: list[dict[str, Any]],
                           verification: Optional[dict[str, Any]]) -> None:
    """Round 33 (W3): fold a live registry verification into the lane.

    verification: the result of identity_adapters.verify_seller_id() —
    verified clears the id_not_verified concern; mismatch is a hard
    finding; unsupported/unavailable keeps the manual-verification penalty
    WITH the reason surfaced.
    """
    if not verification:
        return
    status = verification.get("status")
    if status == "verified":
        return  # registry-confirmed: nothing to add
    if status == "mismatch":
        issues.append({"code": "id_registry_mismatch",
                       "detail": f"registry check FAILED "
                                 f"({verification.get('adapter')}): the ID "
                                 "does not match the registry record — "
                                 "strong indicator of identity fraud",
                       "penalty": _PENALTIES["id_registry_mismatch"]})
    else:  # unsupported / unavailable
        issues.append({"code": "id_not_verified",
                       "detail": f"ID not registry-verified: "
                                 f"{verification.get('reason', status)}",
                       "penalty": _PENALTIES["id_not_verified"]})


def analyze_seller_identity(identity: Optional[dict[str, Any]],
                            verification: Optional[dict[str, Any]] = None,
                            ) -> dict[str, Any]:
    """Analyze seller ID evidence. None -> unavailable.

    verification (Round 33, W3): live registry result from
    identity_adapters.verify_seller_id(); takes precedence over the
    caller-fed id_verified boolean.
    """
    if identity is None:
        return {"status": "unavailable",
                "reason": "no seller ID evidence supplied — the person "
                          "collecting payment is unidentified",
                "issues": [{"code": "no_id",
                            "detail": "seller ID not supplied",
                            "penalty": _PENALTIES["no_id"]}],
                "score_penalty": _PENALTIES["no_id"]}

    issues: list[dict[str, Any]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail, "penalty": _PENALTIES[code]})

    id_name = _s(identity.get("id_name"))
    holder = _s(identity.get("title_holder_name"))
    if id_name and holder and id_name != holder:
        issue("id_name_mismatch",
              f"ID shows '{id_name}' but the title holder is '{holder}' — "
              "the person selling is not the person on the title")
    if identity.get("id_verified") is False and not verification:
        issue("id_not_verified",
              "ID presented but not verified against the issuer (NIN/BVN/"
              "passport registry)")
    _apply_registry_result(issues, verification)
    if not id_name:
        issue("no_id", "no seller ID supplied")
    if identity.get("receipt_provided") is False:
        issue("no_receipt",
              "no original purchase receipt from the seller — the seller's "
              "own acquisition is undocumented")

    penalty = min(sum(i["penalty"] for i in issues), 50)
    out: dict[str, Any] = {"status": "verified" if not issues else "defective",
                           "id_type": identity.get("id_type"),
                           "issues": issues,
                           "score_penalty": penalty}
    if verification:
        out["registry_verification"] = {
            "status": verification.get("status"),
            "adapter": verification.get("adapter"),
            "source": verification.get("source"),
            "registry_reference": verification.get("registry_reference"),
        }
    return out
