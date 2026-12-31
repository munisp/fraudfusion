# Lagos Title Checks (Round 30)

The Lands Bureau due-diligence playbook encoded as service checks. The
composed advisory endpoint is `POST /api/v1/lagos/title-check`
(`api/due_diligence.py`); each lane is an honest pure module — absent data
is reported **unavailable**, never assumed clean.

## The title ladder (`api/title_ladder.py`)

| Rung | What it proves | Failure modes detected |
|---|---|---|
| C of O (statutory root) | Direct grant from the Governor — strongest root | `missing_root` (via title_chain) |
| Governor's Consent | Approval on EVERY transfer of a statutory title (s.22 Land Use Act). A resale without it is legally defective — "C of O covers you" is false for a resale | `consent_gap` (30), `consent_unknown` (10, honest) |
| Registered Deed of Assignment | Chain of owners | `chain_gap` (30) — assignment from a non-owner |
| Excision / Gazette | Family/community land released by government — only legitimate when gazetted | `excision_in_process` (30), `excision_without_gazette` (25) |
| Survey Plan | WHERE the land is | beacon/GPS checks (field report) |
| Seller vs chain | The party selling must be the last consented/recorded owner | `seller_chain_mismatch` (35) |

## Gazette coverage (`api/gazette.py` → `excision_coverage`)

A gazette that exists but covers DIFFERENT coordinates is the classic
Ibeju-Lekki/Epe scam. Coverage is verified as **polygon containment**
(`geospatial.polygon_contains`): the gazetted excision boundary must wholly
contain the surveyed parcel polygon. Statuses: `covered` / `outside_gazette`
(penalty 35 via `gazette_outside` factor) / `unavailable`.

## Survey charting (`api/gazette.py` → `chart_survey`)

Charts the parcel against government overlays (acquisition, road, canal,
committed scheme, railway, pipeline, urban renewal). Any overlap →
`committed` (`chart_committed` factor, weight 45). `overlays=None` →
`unavailable` with the manual fallback named (Office of the
Surveyor-General, Alausa); `overlays=[]` → checked and free.

## Price benchmark (`api/price_benchmarks.py` + `data/lagos_price_benchmarks.json`)

Corridor guide prices for a standard 600sqm plot (data file, refreshable
without deployment; provenance surfaced in every result):

| Area | Guide (₦) | Typical title |
|---|---|---|
| Lekki Phase 1 | 600m – 1.5bn | C of O / Governor's Consent |
| Sangotedo / Abijo GRA | 35m – 45m | C of O / Governor's Consent |
| Ibeju-Lekki (Expressway / FTZ) | 8m – 25m | Excision, developing |
| Ibeju-Lekki (Eleranigbe) | 15m – 45m | Excision / Survey |
| Ibeju-Lekki (Bogije) | 8m – 25m | Excision / Survey |
| Ibeju-Lekki (interior) | 2.5m – 6m | Mixed — verify closest |

Bands: <50% of floor → `below_suspicious` (25); 30–50% below →
`below_caution` (15); >150% of ceiling → `above_review` (10); else
`within_band`. A claimed title tier stronger than the corridor norm fires a
`tier_mismatch` advisory. Unknown areas → `unavailable` (a deviation is
never invented).

## Perfection costs (`api/perfection_costs.py`)

Statutory closing package on the **assessed** value: consent 1.5% + CGT 0.5%
+ stamp duty 0.5% + registration 0.5% ≈ **3%**. Under the May-2026 Blue
Book / FMV schedule the assessed base may be sharply higher — when only the
purchase price is known the estimate is marked PROVISIONAL, and the
advisory always says: get a written Lands Bureau assessment before agreeing
a price. Prime corridors attach the 10–15%-of-price advisory.

## Field report (`api/field_report.py`)

Makes the site inspection data-producing (omo-onile disputes rarely show up
on paper). Hard signals: `omo_onile_claim` (30), `family_dispute_reported`
(25), `beacon_mismatch` (25). Coverage signals: no neighbour interviews
(10), no baale attestation (10), single-visit-only (5), GPS not self-taken
(5). Advisories: "no road/fence/layout → price it as bush, not an estate".

## Endpoint

`POST /api/v1/lagos/title-check` composes all six lanes into one
`risk.score_factors` verdict (`clear | caution | high_risk`) with per-factor
penalties and the full `signals` block for the report. Advisory only — no
persistence; every lane reports its provenance.

Report generator (`reports/generator.py`) renders the new sections
(`title_ladder`, `gazette_coverage`, `chart_survey`, `price_benchmark`,
`perfection_estimate`, `field_report`) when present.

Tests: `tests/test_lagos_title_pack.py` (36 tests).
