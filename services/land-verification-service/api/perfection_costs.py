"""Governor's Consent / title-perfection cost estimator (Round 30).

Lagos buyers routinely budget the land price and forget perfection — then
lose the land to a second buyer who perfects first. This module estimates
the statutory closing package so a due-diligence report can quote the REAL
bill, not the seller's asking price.

Statutory line items (on the assessed value):
  consent fee    1.5%
  capital gains  0.5%
  stamp duty     0.5%
  registration   0.5%
  ----------------
  package        ~3.0%

CRITICAL honest caveat: since the May-2026 Blue Book / Fair Market Value
schedule lifted assessed values sharply (prime areas now report total
closing costs of 10-15% of price), the ASSESSED value — not the purchase
price — is the fee base. When no assessed value is supplied the estimate is
marked PROVISIONAL on the purchase price, and the advisory always says: get
a written assessment from the Lands Bureau before agreeing a price.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

STATUTORY_RATES: dict[str, float] = {
    "consent_fee": 0.015,
    "capital_gains_tax": 0.005,
    "stamp_duty": 0.005,
    "registration": 0.005,
}
PACKAGE_RATE = sum(STATUTORY_RATES.values())  # 0.03

_PRIME_TIERS = {"prime", "lekki_prime", "prime_lekki"}

# Round 31 (checklist gap 8): the 2026 Blue Book / Fair Market Value
# schedule takes effect 1 May 2026 and RAISED assessed values. An
# assessment dated before the effective date was issued under the old
# schedule and underestimates today's consent fees — flag it.
BLUE_BOOK_EFFECTIVE_DATE = "2026-05-01"


def _assessment_pre_blue_book(assessment_date: Any) -> bool:
    """True when the supplied assessment predates the Blue Book schedule."""
    try:
        dt = datetime.fromisoformat(
            str(assessment_date).replace("Z", "+00:00")).replace(tzinfo=None)
        cutoff = datetime.fromisoformat(BLUE_BOOK_EFFECTIVE_DATE)
        return dt < cutoff
    except (TypeError, ValueError):
        return False


def estimate_perfection_costs(
    purchase_price_ngn: Optional[float] = None,
    assessed_value_ngn: Optional[float] = None,
    area_tier: str = "standard",
    assessment_date: Any = None,
    profile: Any = None,
) -> dict[str, Any]:
    """Estimate the consent / perfection package.

    assessed_value_ngn: the Lands Bureau / Blue Book assessed value when
    known — the true fee base. purchase_price_ngn is the provisional
    fallback. area_tier "prime" attaches the prime-corridor advisory.
    assessment_date: date the assessment was issued; assessments predating
    the Blue Book effective date (1 May 2026) are flagged as underestimates.

    profile (Round 32): a state_profiles.StateProfile — the fee schedule,
    consent authority, and per-state advisories (FCT 8%/3-6% ambiguity,
    Rivers Certificate of Deposit, provisional-tariff warnings) come from
    the profile, not hardcoded Lagos rates.
    """
    rates: dict[str, float] = dict(STATUTORY_RATES)
    package_rate = PACKAGE_RATE
    consent_authority = "Governor"
    tariff_provisional = False
    tariff_note: Optional[str] = None
    certificate_of_deposit = False
    if profile is not None:
        rates = dict(getattr(profile, "tariff_schedule", None) or rates)
        package_rate = getattr(profile, "package_rate", None) or sum(rates.values())
        consent_authority = getattr(profile, "consent_authority", consent_authority)
        tariff_provisional = getattr(profile, "tariff_provisional", False)
        tariff_note = getattr(profile, "tariff_note", None)
        certificate_of_deposit = getattr(profile, "certificate_of_deposit", False)
    basis_value: Optional[float] = None
    basis = None
    if assessed_value_ngn is not None:
        try:
            basis_value = float(assessed_value_ngn)
            basis = "assessed_value"
        except (TypeError, ValueError):
            pass
    if basis_value is None and purchase_price_ngn is not None:
        try:
            basis_value = float(purchase_price_ngn)
            basis = "purchase_price"
        except (TypeError, ValueError):
            pass
    if basis_value is None:
        return {"status": "unavailable",
                "reason": "neither assessed value nor purchase price "
                          "supplied — perfection costs not estimable"}

    line_items = {name: round(basis_value * rate, 2)
                  for name, rate in rates.items()}
    total = round(basis_value * package_rate, 2)

    registry = getattr(profile, "registry_name", None) or "the Lands Bureau"
    advisories = [
        f"Obtain a written assessment from {registry} BEFORE agreeing "
        "a price — the assessment, not the asking price, is the real bill",
        "Do not leave the title unperfected ('family receipt + survey' for "
        "years) — that is how buyers lose land to a second buyer who "
        "perfects first",
    ]
    if tariff_provisional:
        advisories.insert(0, f"PROVISIONAL tariff schedule — {tariff_note}")
    if certificate_of_deposit:
        advisories.append(
            "Rivers State perfection runs in three stages including a "
            "Certificate of Deposit step before registration — budget the "
            "full sequence, not just the consent fee")
    if basis == "purchase_price":
        advisories.insert(0, "PROVISIONAL: estimate uses the purchase price "
                             "as the fee base; under the May-2026 Blue Book "
                             "schedule the assessed (FMV) value may be "
                             "sharply higher, especially in prime areas")
    tier = str(area_tier or "").strip().lower()
    if tier in _PRIME_TIERS:
        advisories.append(
            "Prime corridor: post-Blue-Book reports put total closing costs "
            "at 10-15% of price, with prime Lekki consent fees quoted at "
            "₦40m–₦90m — budget accordingly and confirm by assessment")

    pre_blue_book = False
    if basis == "assessed_value" and assessment_date is not None and \
            _assessment_pre_blue_book(assessment_date):
        pre_blue_book = True
        advisories.append(
            f"Assessment is dated {assessment_date} — BEFORE the Blue Book "
            f"effective date {BLUE_BOOK_EFFECTIVE_DATE}; the assessed base "
            "has since risen, so this estimate understates today's fees")

    return {
        "status": "estimated",
        "basis": basis,
        "basis_value_ngn": basis_value,
        "line_items_ngn": line_items,
        "package_rate": package_rate,
        "total_ngn": total,
        "advisories": advisories,
        "provenance": {"statutory_package": " + ".join(
                           f"{k.replace('_', ' ')} {v:.1%}"
                           for k, v in rates.items()),
                       "consent_authority": consent_authority,
                       "tariff_provisional": tariff_provisional,
                       "tariff_note": tariff_note,
                       "blue_book_effective_date": BLUE_BOOK_EFFECTIVE_DATE,
                       "assessment_date": assessment_date,
                       "assessment_pre_blue_book": pre_blue_book},
    }
