"""Per-state land-administration profiles (Round 32).

The Lagos buyer checklist extrapolates nationally because the LEGAL
backbone is federal — the Land Use Act 1978 applies uniformly to all 36
states + FCT (s.22 consent requirement, rights of occupancy, revocation,
the search -> deed -> consent -> stamping -> registration sequence). The
lane LOGIC is therefore state-agnostic; what changes per state is
configuration. This module is that configuration layer.

Per-state parameters:
  code / name
  consent_authority     — "Governor" everywhere except the FCT ("FCT Minister")
  registry_name         — the official search venue (Lands Bureau, AGIS,
                          Ogun Digital Land Registry, Oyo DLSPR, KADGIS...)
  survey_authority      — charting venue (Surveyor-General / AGIS)
  search_fee_ngn        — official search tariff (None = unverified)
  tariff_schedule       — perfection fee rates {consent, cgt, stamp, registration}
  tariff_provisional    — True when the schedule is from secondary 2026
                          guides, not the published state tariff table
  tariff_note           — provenance / ambiguity note surfaced to the user
  extra_root_types      — additional title roots for the title ladder
                          (customary R of O in the North, pre-1978 deeds of
                          conveyance in the SE / parts of the SW)
  excision_applicable   — excision/gazette is a SW practice; the FCT has no
                          excision concept (all FCT land is federal)
  ground_rent_lane      — FCT-only: unpaid ground rent drives revocations
  fraud_vocabulary      — regional aliases mapped onto canonical field-report
                          signals (omo-onile is SW; Oyo's documented pattern
                          is organized land grabbing; aliases score the SAME)
  certificate_of_deposit — Rivers-specific perfection step
  benchmarks_file       — per-state corridor price-benchmark dataset
                          (None = no verified dataset; the price lane then
                          reports unavailable rather than borrowing another
                          state's corridors)
  digitization          — registry digitization note (informational)

Lane code stays generic; it receives the profile and parameterizes itself.
Unknown state codes fall back to the Lagos profile with a warning entry —
never a silent wrong assumption.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class StateProfile:
    code: str
    name: str
    consent_authority: str
    registry_name: str
    survey_authority: str
    search_fee_ngn: Optional[float]
    tariff_schedule: dict[str, float]
    tariff_provisional: bool
    tariff_note: str
    extra_root_types: frozenset = frozenset()
    excision_applicable: bool = True
    ground_rent_lane: bool = False
    fraud_vocabulary: dict[str, str] = field(default_factory=dict)
    certificate_of_deposit: bool = False
    benchmarks_file: Optional[str] = "lagos_price_benchmarks.json"
    digitization: str = ""

    @property
    def package_rate(self) -> float:
        return sum(self.tariff_schedule.values())


_LAGOS_SCHEDULE = {
    "consent_fee": 0.015,
    "capital_gains_tax": 0.005,
    "stamp_duty": 0.005,
    "registration": 0.005,
}

PROFILES: dict[str, StateProfile] = {
    "lagos": StateProfile(
        code="lagos", name="Lagos",
        consent_authority="Governor",
        registry_name="Lands Bureau, Alausa",
        survey_authority="Surveyor-General, Alausa",
        search_fee_ngn=3750.0,
        tariff_schedule=dict(_LAGOS_SCHEDULE),
        tariff_provisional=False,
        tariff_note=("Lagos statutory package ~3% of assessed value "
                     "(consent 1.5% + CGT 0.5% + stamp 0.5% + registration "
                     "0.5%); Blue Book FMV schedule effective 2026-05-01 "
                     "raised assessed values"),
        fraud_vocabulary={"omo_onile_claim": "omo_onile_claim"},
        benchmarks_file="lagos_price_benchmarks.json",
        digitization=("e-GIS live as a pointer; Alausa search + charting "
                      "remain authoritative; blockchain land-registry "
                      "rollout announced"),
    ),
    "fct": StateProfile(
        code="fct", name="Federal Capital Territory (Abuja)",
        consent_authority="FCT Minister",
        registry_name="Abuja Geographic Information Systems (AGIS)",
        survey_authority="AGIS",
        search_fee_ngn=None,
        tariff_schedule={
            "consent_fee": 0.08,
            "capital_gains_tax": 0.005,
            "stamp_duty": 0.005,
            "registration": 0.005,
        },
        tariff_provisional=True,
        tariff_note=("AMBIGUOUS 2026 guidance: AGIS lists 8% of assessed "
                     "value for a Deed of Assignment while practitioner "
                     "guides quote 3-6% for the Minister's consent — the "
                     "written AGIS assessment is the only authoritative "
                     "figure; budget the 8% ceiling"),
        extra_root_types=frozenset({"customary_right_of_occupancy"}),
        excision_applicable=False,  # all FCT land is federal; no excision
        ground_rent_lane=True,      # unpaid ground rent drove the 2025-26
                                    # revocation wave
        fraud_vocabulary={"omo_onile_claim": "omo_onile_claim"},
        benchmarks_file="fct_price_benchmarks.json",
        digitization="AGIS is the most digitized registry in the country",
    ),
    "ogun": StateProfile(
        code="ogun", name="Ogun",
        consent_authority="Governor",
        registry_name="Ogun Digital Land Registry Portal",
        survey_authority="Ogun State Surveyor-General",
        search_fee_ngn=None,
        tariff_schedule=dict(_LAGOS_SCHEDULE),
        tariff_provisional=True,
        tariff_note=("Ogun consent/search tariffs not independently "
                     "verified against the 2026 state schedule — confirm "
                     "on the Digital Land Registry Portal; statutory "
                     "package structure assumed Lagos-analogous"),
        fraud_vocabulary={"omo_onile_claim": "omo_onile_claim"},
        benchmarks_file="ogun_price_benchmarks.json",
        digitization=("Governor's Consent moved fully online via the "
                      "Digital Land Registry Portal, April 2026"),
    ),
    "oyo": StateProfile(
        code="oyo", name="Oyo",
        consent_authority="Governor",
        registry_name="Oyo State Lands Registry / DLSPR",
        survey_authority="Oyo Digital Land Survey Plan Registry (DLSPR)",
        search_fee_ngn=None,
        tariff_schedule=dict(_LAGOS_SCHEDULE),
        tariff_provisional=True,
        tariff_note=("Oyo tariffs not independently verified — confirm "
                     "with the state Lands Registry; statutory package "
                     "structure assumed Lagos-analogous"),
        extra_root_types=frozenset({"deed_of_conveyance"}),
        # Oyo's documented fraud pattern is organized land grabbing; it
        # scores through the SAME canonical signal as omo-onile.
        fraud_vocabulary={"omo_onile_claim": "omo_onile_claim",
                          "land_grabbing": "omo_onile_claim"},
        benchmarks_file="oyo_price_benchmarks.json",
        digitization=("Digital Land Survey Plan Registry (DLSPR) launched "
                      "July 2026 for survey-plan registration, management "
                      "and verification"),
    ),
    "rivers": StateProfile(
        code="rivers", name="Rivers",
        consent_authority="Governor",
        registry_name="Rivers State Lands Registry",
        survey_authority="Rivers State Surveyor-General",
        search_fee_ngn=None,
        tariff_schedule=dict(_LAGOS_SCHEDULE),
        tariff_provisional=True,
        tariff_note=("Rivers perfection runs in three stages INCLUDING a "
                     "Certificate of Deposit step before registration; "
                     "tariffs not independently verified — confirm with "
                     "the state Lands Registry"),
        certificate_of_deposit=True,
        fraud_vocabulary={"omo_onile_claim": "omo_onile_claim"},
        benchmarks_file=None,  # no verified Port Harcourt corridor dataset
        digitization="no verified corridor dataset yet — the price lane "
                    "reports unavailable rather than borrowing Lagos data",
    ),
    "enugu": StateProfile(
        code="enugu", name="Enugu",
        consent_authority="Governor",
        registry_name="Enugu State Lands Registry",
        survey_authority="Enugu State Surveyor-General",
        search_fee_ngn=None,
        tariff_schedule=dict(_LAGOS_SCHEDULE),
        tariff_provisional=True,
        tariff_note=("Enugu tariffs not independently verified — confirm "
                     "with the state Lands Registry; statutory package "
                     "structure assumed Lagos-analogous"),
        extra_root_types=frozenset({"deed_of_conveyance"}),
        fraud_vocabulary={"omo_onile_claim": "omo_onile_claim"},
        benchmarks_file=None,  # no verified Enugu corridor dataset
        digitization=("Registry significantly digitized including "
                      "e-C of O issuance; no verified corridor dataset "
                      "yet — the price lane reports unavailable"),
    ),
    "kaduna": StateProfile(
        code="kaduna", name="Kaduna",
        consent_authority="Governor",
        registry_name="KADGIS (Kaduna Geographic Information Service)",
        survey_authority="KADGIS",
        search_fee_ngn=None,
        tariff_schedule=dict(_LAGOS_SCHEDULE),
        tariff_provisional=True,
        tariff_note=("Kaduna tariffs not independently verified — confirm "
                     "with KADGIS; statutory package structure assumed "
                     "Lagos-analogous"),
        # Northern states commonly use customary Rights of Occupancy —
        # weaker titles that lenders treat cautiously.
        extra_root_types=frozenset({"customary_right_of_occupancy"}),
        fraud_vocabulary={"omo_onile_claim": "omo_onile_claim"},
        benchmarks_file=None,  # no verified Kaduna corridor dataset
        digitization=("KADGIS among the earlier digitized registries; "
                      "no verified corridor dataset yet — the price lane "
                      "reports unavailable"),
    ),
}

_ALIASES = {
    "abuja": "fct", "fct_abuja": "fct", "fct-abuja": "fct",
    "ogun_state": "ogun", "oyo_state": "oyo", "rivers_state": "rivers",
}


def get_profile(state: Any) -> tuple[StateProfile, Optional[str]]:
    """Resolve a state code/name to a profile.

    Returns (profile, warning). Unknown states fall back to Lagos with an
    explicit warning — a wrong assumption is never silent.
    """
    code = str(state or "lagos").strip().lower().replace(" ", "_")
    code = _ALIASES.get(code, code)
    profile = PROFILES.get(code)
    if profile is not None:
        return profile, None
    return PROFILES["lagos"], (
        f"no profile for state '{state}' — falling back to the Lagos "
        "profile; tariffs, agencies, and benchmarks may not apply")
