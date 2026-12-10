# AML Typology Coverage Matrix

Round 33, W17. Maps the NFIU/EFCC typologies an examiner will ask about to
what the platform deterministically enforces today — and honestly marks what
is ML-assisted or not yet covered. Nothing in this document claims coverage
that the code does not deliver.

## Regulatory backbone

| Obligation | Instrument | Platform implementation | Status |
|---|---|---|---|
| Currency Transaction Report ≥ ₦10,000,000 (single NGN cash/transfer) | MLPPA 2022 / NFIU CTR rules | `aml-monitor/handlers/regulatory.go` — `isCTRReportable()` with env-tunable `CTR_THRESHOLD_NGN` (default ₦10M) | Enforced (deterministic) |
| Suspicious Transaction Report within 72 hours of suspicion | MLPPA 2022 s.7 / NFIU guidance | `regulatory.go` — STR workflow with 72h SLA clock and `strSLABreaches` breach counter exposed on the metrics endpoint | Enforced (deterministic) |
| Sanctions/watchlist screening before transaction execution | UNSC + Nigerian domestic lists | `aml-monitor/handlers/watchlist.go` — exact + fuzzy name matching at ingestion | Enforced (deterministic) |
| Record retention (≥ 5 years) | MLPPA 2022 s.8 | Postgres `aml_*` tables, no delete paths in the service | Enforced (by design — no deletion API) |

## Typology matrix

| Typology (NFIU/EFCC language) | Detection | Deterministic or ML | Test evidence | Status |
|---|---|---|---|---|
| **Structuring / smurfing** — repeated transfers just under the CTR threshold whose aggregate exceeds it | `handlers/structuring.go` — 24h window, ≥3 transactions in [0.7×, 1×) of threshold, aggregate ≥ 2× threshold → score 75, analyst-review signal | **Deterministic** (Round 33) | 9 table tests in `structuring_test.go` | Covered |
| **Threshold-avoidance variants** (round-amount splitting across counterparties) | Grouping key is account+counterparty; cross-counterparty fan-out is a **partial** gap — flagged below | Partial | — | Partial — cross-counterparty aggregation is the W17 follow-up for the events consumer |
| **Rapid movement / velocity** — funds in and out within minutes, pass-through accounts | ML scoring path (`mlclient`) consumes transaction velocity features from fraud-signals | ML-assisted | `mlclient` tests green | ML-assisted — a deterministic velocity rule is a candidate for the next wave |
| **Layering through property** — real-estate purchase used to place illicit funds | Land vertical: deal gate blocks payment without verified search + charting; seller-identity registry verification (W3) ties the payee to NIN/BVN | **Deterministic** (land vertical) | land-verification-service tests (225+) | Covered in the land vertical |
| **Identity fraud / false KYC** | kyc-api BVN/NIN registry adapters (fail-closed, live-capable) + doc-verification liveness and forgery signals | Deterministic + ML | kyc-api + doc-verification suites | Covered |
| **Shell-company layering** | KYB flow: CAC registry lookup, director UBO extraction (onboarding-service) | Deterministic | 34 KYB tests | Covered |
| **Politically exposed persons (PEP)** | Watchlist handler screens names; PEP risk-rating uplift is policy config, not code | Partial | watchlist tests | Partial — PEP uplift lives in tenant policy; a default PEP ruleset is a candidate enhancement |
| **Trade-based laundering** | Not in scope for current verticals | — | — | Not covered — out of declared scope |
| **Crypto-asset off-ramps** | Not in scope (no VASP integration) | — | — | Not covered — out of declared scope |

## Honest gaps and next candidates

1. **Cross-counterparty structuring fan-out** — the deterministic rule groups
   by account+counterparty. An account splitting ₦9.9M across five different
   counterparties in one day evades the rule. The events consumer (W5) is the
   right place to aggregate per-account across counterparties; tracked as the
   W17 residual.
2. **Deterministic velocity rule** — today velocity is an ML feature only.
   A simple in/out ratio rule would give examiners an explainable second leg.
3. **Default PEP ruleset** — screening exists; the risk uplift is tenant
   policy. Ship a sane default ruleset so a fresh deployment is not silent.

## Examiner evidence pack

- CTR: `handlers/regulatory.go` + `regulatory_test.go`
- STR 72h SLA: `regulatory.go` (SLA clock + breach counter)
- Watchlist: `handlers/watchlist.go` + tests
- Structuring: `handlers/structuring.go` + `structuring_test.go` (Round 33)
- This matrix: review every quarter and after any NFIU circular.
