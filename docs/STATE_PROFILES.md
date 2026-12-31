# State Profiles (Round 32)

Extrapolates the Lagos buyer checklist to all Nigerian states + FCT. The
legal backbone is federal — the Land Use Act 1978 applies uniformly across
the 36 states + FCT (s.22 consent requirement, rights of occupancy,
revocation, the search → deed → consent → stamping → registration
sequence) — so lane **logic** is state-agnostic and per-state differences
are **configuration**, carried in `api/state_profiles.py`.

## Architecture

Every lane accepts a `StateProfile` (or a parameter derived from one) and
parameterizes itself; the endpoint resolves the profile once from the
`state` input field and threads it through all 13 lanes. Unknown states
fall back to Lagos **with an explicit warning** — a wrong assumption is
never silent.

## Registered profiles

| Code | Name | Consent authority | Registry | Excision | Ground-rent lane | Tariff | Benchmarks |
|---|---|---|---|---|---|---|---|
| `lagos` | Lagos | Governor | Lands Bureau, Alausa | ✅ | — | 3.0% verified | ✅ |
| `fct` | FCT (Abuja) | FCT Minister | AGIS | ❌ (all land federal) | ✅ | 9.5% ceiling, **provisional** (AGIS 8% vs 3–6% guides ambiguity) | ✅ |
| `ogun` | Ogun | Governor | Digital Land Registry Portal | ✅ | — | 3.0% provisional | ✅ |
| `oyo` | Oyo | Governor | Lands Registry / DLSPR | ✅ | — | 3.0% provisional | ✅ |
| `rivers` | Rivers | Governor | Lands Registry | ✅ | — | 3.0% provisional + Certificate of Deposit advisory | — |
| `enugu` | Enugu | Governor | Lands Registry | ✅ | — | 3.0% provisional | — |
| `kaduna` | Kaduna | Governor | KADGIS | ✅ | — | 3.0% provisional | — |

Aliases: `abuja`, `fct_abuja`, `ogun_state`, `oyo_state`, `rivers_state`.

States with `benchmarks_file = None` report the price lane `unavailable`
rather than borrowing another state's corridors.

## Per-state behavior changes

### Title ladder (`profile=`)
- **Extra root types**: `customary_right_of_occupancy` (FCT, Kaduna) →
  ladder `customary_rofo` + advisory penalty 10 (weaker title, lender
  caution); `deed_of_conveyance` (Oyo, Enugu) → treated as statutory root.
- **Consent authority naming**: FCT issues name the "FCT Minister", not
  "Governor".
- **Excision not applicable** (FCT): an excision *claim* is itself flagged
  `excision_without_gazette` — excision is not a title concept there.

### Gazette coverage (`excision_applicable=`)
- FCT → `not_applicable` instead of `unavailable`.

### Perfection costs (`profile=`)
- Fee schedule, package rate, and consent authority come from the profile.
- `tariff_provisional=True` prepends a PROVISIONAL advisory with the
  provenance note (e.g., the FCT 8%/3–6% ambiguity — the written AGIS
  assessment is authoritative; budget the 8% ceiling).
- Rivers appends the **Certificate of Deposit** three-stage advisory.
- The written-assessment advisory names the profile's registry (AGIS,
  KADGIS, Digital Land Registry Portal...).

### Ground rent (`api/ground_rent.py`, FCT-only)
Unpaid ground rent was the main driver of the 2025–26 FCTA revocation
wave; the buyer inherits arrears AND revocation exposure.
- `ground_rent_arrears` 40 · `ground_rent_unverified` 15 · cap 50
- `applicable=False` → `not_applicable` (Lagos and other states).

### Field report (`aliases=`)
Regional vocabulary maps onto canonical signals: Oyo's documented
**land_grabbing** pattern scores as `omo_onile_claim` (same penalty), with
the regional name preserved in the detail string.

### Price benchmarks (`benchmarks_file=`)
Per-state corridor datasets in `data/`:
- `fct_price_benchmarks.json` — Maitama/Asokoro, Wuse II/Guzape/Jabi,
  Gwarinpa/Life Camp, Kubwa/Gwagwalada, Lugbe/Airport Road, Kuje/area councils
- `ogun_price_benchmarks.json` — Mowe/Ofada/Ibafo (omo-onile corridor),
  Arepo/Magboro, Berger/Ojodu border, Abeokuta GRA/interior, Sagamu/Ijebu-Ode
- `oyo_price_benchmarks.json` — Ibadan GRA, Alakia, Moniya, Oluyole, interior

All carry PROVISIONAL provenance (secondary 2026 guides, not official
valuations) — deviation signal only.

## Endpoint

`POST /api/v1/lagos/title-check` accepts `state` (default `lagos`) and
`ground_rent`. The response's `signals.state_profile` echoes the resolved
profile (code, consent authority, registry, search fee, digitization note,
fallback warning if any).

## Adding a new state

1. Add a `StateProfile` entry to `PROFILES` (consent authority, registry,
   tariff schedule + provenance note, excision flag, root types, vocabulary,
   benchmarks file).
2. Add a `data/<state>_price_benchmarks.json` when verified corridor data
   exists — otherwise leave `benchmarks_file=None` (honest unavailable).
3. Add profile tests to `tests/test_state_profiles.py`.

## Tests

`tests/test_state_profiles.py` — 43 tests across 8 classes: registry
integrity, aliases, fallback warning, ladder root-type/consent-authority/
excision behavior, gazette switch, per-state tariffs + advisories,
ground-rent lane, per-state benchmarks (including no-borrowing),
field-report aliases, and 9 endpoint tests. Full service suite:
**225 passed, zero regressions** (all Round 30/31 tests pass unchanged —
backward compatible).
