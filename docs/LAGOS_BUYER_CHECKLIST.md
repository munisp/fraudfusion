# Lagos Buyer-Checklist Lanes (Round 31)

Extends the Round 30 Lagos title-check pack with the remaining gaps from the
"Lagos Land Title Checklist" (the one-page buyer due-diligence sheet). Six new
lanes, one deal gate, and Blue Book provenance — all with the platform's
honest-unavailable discipline: absent inputs downgrade to `unavailable`,
never fake confidence, and the **deal gate blocks payment** when required
verification is missing.

## The deal rule

> No verified search + charting = no payment. No perfected title after
> purchase = do not hold land on receipt alone.

A risk score quantifies known hazards; the deal gate (`api/deal_gate.py`)
encodes what a score cannot — *we do not know enough to proceed*. The gate
returns `proceed | blocked`, independent of the numeric score. A low score
with no search is still blocked: the score is blind to what was never checked.

**Blocking conditions**

| Blocker | Source signal |
|---|---|
| `no_history` / `seller_chain_mismatch` | title ladder issues |
| `outside_gazette` | gazette coverage |
| `chart_committed` | committed overlay intersects the parcel |
| `charting_unverified` | charting not performed (deal rule) |
| `active_encumbrance` | encumbered register search |
| `search_unverified` | official search not performed (deal rule) |
| `survey_unverified` | no survey plan supplied |

## New lanes

### 1. Encumbrances — `api/encumbrances.py`

The Lands Bureau official search (Alausa, tariff ~₦3,750) answers what the
title documents cannot: what claims sit on the title *now*.

| Issue | Penalty |
|---|---|
| `active_mortgage` | 35 |
| `caveat_registered` | 30 |
| `charge_registered` | 30 |
| `litigation_active` | 40 |
| `search_outdated` (>90 days) | 15 |
| `no_search` | 25 |

Cap 70. `None` → `unavailable` ("no search" is not "no encumbrance").
Discharged/vacated/settled records are ignored.

### 2. Estate / developer pack — `api/estate_pack.py`

For estate allocations, the question shifts from "does this plot have title"
to "does the estate have title, and is this plot validly allocated".

| Issue | Penalty |
|---|---|
| `no_mother_title` | 30 |
| `mother_title_unverified` | 20 |
| `no_layout_approval` | 25 |
| `no_allocation_letter` | 20 |
| `developer_unverified` | 15 |
| `pack_unavailable` | 15 |

Cap 60. `is_estate=false` → `not_applicable` (standalone purchase).

### 3. Survey-plan authenticity — `api/survey_plan.py`

| Issue | Penalty |
|---|---|
| `unsigned_survey` | 25 |
| `photocopied_survey` | 20 |
| `unregistered_surveyor` | 25 |
| `survey_plot_mismatch` | 30 |
| `no_survey` | 20 |

Cap 60. Plan coordinates are compared against the parcel beacons — a
mismatch means the plan belongs to a different plot.

### 4. Payment-terms safety — `api/payment_terms.py`

Payment rails are where land fraud is completed; this lane is the land-side
mirror of the platform's BEC detector (change-of-account pattern).

| Issue | Penalty |
|---|---|
| `cash_payment` | 30 |
| `third_party_account` | 35 |
| `payee_mismatch` | 35 |
| `no_same_day_docs` | 10 |
| `urgency_pressure` | 20 |
| `terms_unavailable` | 15 |

Cap 60. `pressure_to_pay` accepted as alias for `urgency_pressure`.

### 5. Seller identity — `api/seller_identity.py`

| Issue | Penalty |
|---|---|
| `id_name_mismatch` | 35 |
| `id_not_verified` | 15 |
| `no_id` | 20 |
| `no_receipt` | 10 |

Cap 50. Complements the title ladder (which checks the seller against the
recorded chain); this lane checks the identity document itself.

### 6. Behavioral red flags — `api/red_flags.py`

Walk-away flags supplied as explicit boolean observations (buyer/agent
interview), never inferred from free text.

| Flag → issue | Penalty |
|---|---|
| `title_coming` → "title is coming" | 30 |
| `excision_after_payment` | 30 |
| `consent_not_needed_claim` → `consent_denial_claim` | 25 |
| `only_survey_receipt` → `docs_only_survey_receipt` | 25 |
| `unsigned_docs` → `unsigned_docs_presented` | 20 |
| `price_far_below_neighbours` → `price_far_below` | 20 (advisory) |
| `verification_refused` | 35 |
| `flags_unavailable` | 10 |

Cap 60. Refusing verification **is** the finding — the single heaviest flag.

## Blue Book provenance — `api/perfection_costs.py`

The 2026 Blue Book / FMV schedule takes effect **1 May 2026** and raised
assessed values. `estimate_perfection_costs(..., assessment_date=...)` now:

- carries `provenance.blue_book_effective_date` and
  `provenance.assessment_date`;
- sets `provenance.assessment_pre_blue_book = true` and attaches an
  advisory when the assessment predates the effective date — the estimate
  then *understates* today's consent fees.

## Endpoint integration

`POST /api/v1/lagos/title-check` accepts the new optional inputs
(`encumbrance_search`, `estate_pack`, `is_estate`, `survey_plan`,
`payment_terms`, `seller_identity`, `red_flags`, `assessment_date`),
composes all twelve lanes into `signals`, scores via `risk.score_factors`,
evaluates the deal gate, and returns:

```json
{
  "verdict": "blocked | clear | caution | high_risk",
  "risk_score": 0,
  "band": "clear",
  "factors": [],
  "deal_gate": {"status": "proceed", "blockers": [], "rule": "..."},
  "signals": {"title_ladder": ..., "gazette_coverage": ..., ...,
              "encumbrances": ..., "deal-gate inputs": "..."}
}
```

`verdict` = `blocked` whenever the gate blocks, else the band. The report
generator renders all twelve lane sections plus the deal gate.

## Risk weights

`api/risk.py` adds zero-weight entries (`encumbrances`, `estate_pack`,
`survey_plan`, `payment_terms`, `seller_identity`, `red_flags`) — penalties
are supplied by each module's cap, same convention as `title_ladder` and
`field_report`.

## Tests

`tests/test_lagos_buyer_checklist.py` — 50 tests across 10 classes plus
endpoint tests: clean pack → `proceed`/`clear`; scam composite → `blocked`
+ `high_risk` with all factor codes; empty pack → gate blocked on
`search_unverified` + `charting_unverified`; gate blocks a low score with
missing search; standalone estate → `not_applicable`; pre-Blue-Book
assessment propagates. Full service suite: **182 passed, zero regressions**.
