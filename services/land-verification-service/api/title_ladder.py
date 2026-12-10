"""Lagos title-ladder and Governor's Consent chain analysis (Round 30).

The Lagos title ladder, per the Lands Bureau due-diligence playbook:

  C of O (statutory root)   — direct grant from the Governor; the strongest
                              root of title.
  Governor's Consent        — NOT a separate title: the Governor's approval
                              required on EVERY transfer of a statutory title
                              (s.22 Land Use Act 1978). A transfer without it
                              is legally defective — "C of O covers you" is
                              false for a resale.
  Registered Deed of        — proves the chain of owners between consents.
  Assignment / Conveyance
  Excision / Gazette        — family/community land released by government.
                              Legitimate ONLY when gazetted, and only for the
                              gazetted coordinates (see api/gazette.py).
  Survey Plan               — proves WHERE the land is, not who claims it.

Pure functions over adapter record dicts; never raises on partial data.
Every record may carry: owner_name, from_name (assignor), transfer_type,
transfer_date, has_governor_consent (bool), consent_date, deed_ref,
gazette_ref, gazette_date, gazette_status ("gazetted" | "in_process").

Issues emitted (penalty model feeds api/risk.py via the caller):
  consent_gap            30 — a statutory-title transfer with NO Governor's
                              Consent recorded; the transfer is defective
  seller_chain_mismatch  35 — the party selling is NOT the last recorded/
                              consented owner (a link is missing or forged)
  chain_gap              30 — an assignment FROM someone who is not the
                              previous recorded owner
  excision_in_process    30 — "excision in process" is not a title; classic
                              pre-payment red flag ("we'll do excision after
                              you pay")
  excision_without_gazette 25 — excision root with no gazette reference
  consent_unknown        10 — consent status not recorded for a transfer
                              (honest unavailability, capped to one issue)

Complements api/title_chain.py (root/flip/churn); this module encodes the
LAGOS-SPECIFIC consent and excision semantics on top.
"""

from __future__ import annotations

from typing import Any, Optional

_STATUTORY_ROOT_TYPES = {
    "certificate_of_occupancy", "registration", "allocation", "grant",
}
_EXCISION_ROOT_TYPES = {"excision", "gazette", "excision_gazette"}
_TRANSFER_TYPES = {"assignment", "sale", "transfer", "conveyance", "devolution"}

_PENALTIES = {
    "consent_gap": 30,
    "seller_chain_mismatch": 35,
    "chain_gap": 30,
    "excision_in_process": 30,
    "excision_without_gazette": 25,
    "consent_unknown": 10,
    "no_history": 40,
    # Round 32: customary Rights of Occupancy (common in northern states)
    # are weaker titles — lenders treat them cautiously; advisory penalty.
    "customary_rofo": 10,
}


def _s(value: Any) -> str:
    return str(value or "").strip().lower()


def analyze_title_ladder(
    records: list[dict[str, Any]],
    seller_name: Optional[str] = None,
    profile: Any = None,
) -> dict[str, Any]:
    """Analyze an ordered (oldest-first) registry transfer history against
    the consent ladder.

    seller_name: the party currently offering the parcel — checked against
    the LAST recorded/consented owner.

    profile (Round 32): a state_profiles.StateProfile. Adds the state's
    extra root types (customary R of O in the North, pre-1978 deeds of
    conveyance in the SE/SW), names the consent authority correctly
    (Governor vs FCT Minister), and disables excision semantics where the
    state has no excision concept (FCT — all land is federal).
    """
    consent_authority = getattr(profile, "consent_authority", "Governor")
    extra_roots = {str(t).strip().lower()
                   for t in (getattr(profile, "extra_root_types", None) or ())}
    excision_applicable = getattr(profile, "excision_applicable", True)

    issues: list[dict[str, str]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail,
                       "penalty": _PENALTIES[code]})

    if not records:
        return {"ladder": "unknown", "issues": [
            {"code": "no_history", "detail": "no registry history records",
             "penalty": _PENALTIES["no_history"]}], "score_penalty": 40}

    root = records[0]
    root_type = _s(root.get("transfer_type"))

    # ---- ladder classification ---------------------------------------------
    if root_type in _STATUTORY_ROOT_TYPES:
        ladder = "statutory"
    elif root_type in _EXCISION_ROOT_TYPES and excision_applicable:
        ladder = "excision"
        gazette_status = _s(root.get("gazette_status"))
        if gazette_status in ("in_process", "pending", "processing"):
            issue("excision_in_process",
                  "excision is recorded as IN PROCESS — not a title; "
                  "payment before gazetting is the classic family-land scam")
        elif not _s(root.get("gazette_ref")):
            issue("excision_without_gazette",
                  "excision root of title has no gazette reference — "
                  "unverifiable against the Gazette")
    elif root_type in _EXCISION_ROOT_TYPES and not excision_applicable:
        # e.g. FCT: excision is not a title concept there — all land is
        # federal. An "excision" claim is itself a red flag.
        ladder = "unknown"
        issue("excision_without_gazette",
              f"'excision' is not a title concept in this state — all land "
              f"is administered by {consent_authority}; an excision claim "
              "here cannot be what it purports to be")
    elif root_type in extra_roots:
        if root_type == "customary_right_of_occupancy":
            ladder = "customary_rofo"
            issue("customary_rofo",
                  "customary Right of Occupancy root — a weaker title than "
                  "a statutory C of O / R of O; lenders treat it "
                  "cautiously; confirm convertibility before pricing it "
                  "as statutory")
        else:
            ladder = "statutory"  # pre-1978 deed of conveyance: court-
                                  # accepted root, treated as statutory
    else:
        ladder = "unknown"

    # ---- consent chain ------------------------------------------------------
    consent_unknown_flagged = False
    prev_owner = _s(root.get("owner_name"))
    last_consented_owner = prev_owner
    for rec in records[1:]:
        rtype = _s(rec.get("transfer_type"))
        from_name = _s(rec.get("from_name"))
        owner = _s(rec.get("owner_name"))
        if from_name and prev_owner and from_name != prev_owner:
            issue("chain_gap",
                  f"assignment from '{from_name}' but the previous recorded "
                  f"owner is '{prev_owner}' — a deed link is missing or forged")
        consent = rec.get("has_governor_consent")
        if rtype in _TRANSFER_TYPES and ladder == "statutory":
            if consent is False:
                issue("consent_gap",
                      f"transfer to '{owner or 'unknown'}' has NO "
                      f"{consent_authority}'s Consent — a statutory-title "
                      "resale without consent is legally defective "
                      "(s.22 Land Use Act)")
            elif consent is None and not consent_unknown_flagged:
                consent_unknown_flagged = True
                issue("consent_unknown",
                      "Governor's Consent status not recorded for at least "
                      "one transfer — confirm at the Lands Bureau, Alausa")
            if consent:
                last_consented_owner = owner or last_consented_owner
        elif consent:
            last_consented_owner = owner or last_consented_owner
        prev_owner = owner or prev_owner

    # ---- seller-vs-chain ----------------------------------------------------
    seller = _s(seller_name)
    if seller:
        anchor = last_consented_owner or prev_owner
        if anchor and seller != anchor:
            issue("seller_chain_mismatch",
                  f"'{seller}' is selling, but the last recorded/consented "
                  f"owner is '{anchor}' — a gap between them is the buyer's "
                  "problem after payment")

    penalty = min(sum(i["penalty"] for i in issues), 70)
    return {
        "ladder": ladder,
        "root_type": root_type or "unknown",
        "last_consented_owner": last_consented_owner or None,
        "issues": issues,
        "score_penalty": penalty,
    }
