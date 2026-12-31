# Fraud Signals Service

Developing-market fraud detectors, exposed as a mesh service and implemented
in **four languages** (Python reference, TypeScript SDK, Go, Rust) pinned to
one parity contract.

## The detectors

The Round-1 nine plus the Round-29 twelve (21 total). All twenty-one ship in
all four language ports and are pinned by the same parity fixture.

| Detector | Endpoint | Pattern |
|---|---|---|
| `app_scam` | `POST /api/v1/signals/app_scam` | Authorized-push-payment / social-engineering scams (payee novelty, amount outlier, rushed session, new device, payee mule score) |
| `mule` | `POST /api/v1/signals/mule` | Money-mule behaviour (pass-through ratio, fan-in, dormancy burst, shared-device clusters, high-risk sender fan-in) |
| `agent` | `POST /api/v1/signals/agent` | Agent-banking / mobile-money fraud (velocity spike, structuring below ₦50k, off-location, float diversion) |
| `loan_stacking` | `POST /api/v1/signals/loan_stacking` | Cross-lender stacking & bust-out (≥3 lenders in 14d, first-payment default, thin file, forged income docs) |
| `issuance` | `POST /api/v1/signals/issuance` | Insider-issued *genuine* documents (officer velocity z-score, after-hours issuance, sequence gaps, registry/survey mismatch, beneficiary burst, four-eyes) |
| `channel` | `POST /api/v1/signals/channel` | USSD / feature-phone fraud (SIM-swap recency, SIM-age step-up, post-swap cumulative drain, new IMEI high-value, fake-alert integrity, low phone tenure) |
| `ghost_payroll` | `POST /api/v1/signals/ghost_payroll` | Ghost workers (shared salary accounts, duplicate identities, salary-only accounts, deceased-registry hits) |
| `subsidy` | `POST /api/v1/signals/subsidy` | Phantom-farmer subsidy fraud (implausible ₦/ha, farm outside LGA, duplicate claimants, no field activity) |
| `behavioral` | `POST /api/v1/signals/behavioral` | Population-z behavioral outlier scoring (numeric payload metrics vs subject baseline; z ≥ 3 review, z ≥ 4.5 block; min 10-point baseline) |
| `bec` | `POST /api/v1/signals/bec` | Business email compromise / invoice redirection (beneficiary account change, change-then-pay window <72h, lookalike sender domain, Reply-To mismatch, urgency pressure, invoice amount/ref anomalies) |
| `bust_out` | `POST /api/v1/signals/bust_out` | First-party credit bust-out, longitudinal variant (maxed line at early tenure, utilization ramp ≥20pts/3m, inquiry burst, broken on-time streak, minimum-payment streak, exposure vs income, cash-advance spike) |
| `synthetic_identity` | `POST /api/v1/signals/synthetic_identity` | Fabricated (not stolen) identity — time arithmetic: all attributes fresh, piggybacking on unrelated accounts, first-year credit velocity, address hopping, young phone, no digital footprint, identity-embedder anomaly, impossible document dates |
| `procurement` | `POST /api/v1/signals/procurement` | Procurement fraud (ghost vendor banked as employee, young vendor big contract, single bid, bid rotation, price inflation, split purchases trimmed under the approval threshold, officer-vendor capture) |
| `promo_abuse` | `POST /api/v1/signals/promo_abuse` | Promo / referral / bonus abuse (device and instrument farms, brand-new accounts, 24h redeem velocity, referral cycles, no organic activity) |
| `tbml` | `POST /api/v1/signals/tbml` | Trade-based money laundering (invoice vs benchmark deviation ≥25%, goods/value mismatch, third-country payment routing, circular trade, high-risk corridor, young counterparty, rapid resale) |
| `insurance_claim` | `POST /api/v1/signals/insurance_claim` | Insurance claims fraud (repeat claimant, young-policy claim, max-coverage claim, provider collusion fan-out ≥5, staged-accident clusters, late documentation, upcoding) |
| `telco` | `POST /api/v1/signals/telco` | Telco fraud (SIM-registration mismatch, no-history premium usage, IRSF premium burst ≥50/24h, concurrent-call SIM box, IMEI churn, Wangiri one-ring pattern) |
| `tax_vat` | `POST /api/v1/signals/tax_vat` | VAT missing-trader / carousel fraud (new entity + high turnover, zero-rated dominance, input/output gap ≥40%, non-filer in the chain, phoenix directors, refund velocity) |
| `romance_scam` | `POST /api/v1/signals/romance_scam` | Romance / pig-butchering payment patterns — transaction-behavioural signals ONLY (escalating remittances, young relationship large sum, never-met counterparty, crypto off-ramp, credit-funded transfers, mule-like counterparty). Ethics contract: no protected attributes are read or inferred. |
| `ad_fraud` | `POST /api/v1/signals/ad_fraud` | Ad fraud (median click-to-install <5s bots, device click flood, SDK spoofing, emulator signature, datacenter IP, empty conversions) |
| `card_atm` | `POST /api/v1/signals/card_atm` | Card-present / ATM / cheque-kiting fraud (impossible travel ≥900 km/h caller-computed, card testing, skimming-cluster ATM, PIN-change cash-out, magstripe fallback, kiting window) |

## Contract

Every detector is a pure function `(payload, history) -> (score, verdict, factors)`:

- **score** 0..1, additive over explainable factors `{code, detail, weight}`
- **verdict** bands: `score >= 0.70 → "block"`, `>= 0.35 → "review"`, else `"clear"`
- **no fabrication**: missing history produces a `history_unavailable` factor
  note, never an assumed baseline

The API layer adds the stateful parts:

- `POST /api/v1/signals/events` — ingest facts (`{kind, subject_id, payload}`)
  that velocity/pattern detectors query as history windows
- `POST /api/v1/signals/{detector}` — evaluate; merges inline `events` with
  stored history for `subject_id`, records the triggering event, appends a
  **hash-chained** audit row, returns `{score, verdict, factors, audit_hash}`
- `GET /api/v1/signals/chain/{detector}` — verify the tamper-evident eval chain
- `GET /health`, `GET /api/v1/integrations/status`

## Cross-language parity

`fixtures/detector_cases.json` is generated from the Python reference
(`tests/generate_fixtures.py`) and consumed by all four ports:

| Language | Location | Test |
|---|---|---|
| Python (reference) | `services/python/fraud-signals/detectors.py` | `tests/test_fixture_parity.py` |
| TypeScript | `sdks/typescript/src/fraud-signals.ts` | `test/fraud-signals.test.ts` (`npm test`) |
| Go | `services/go/fraud-signals-detector/detectors.go` | `detectors_test.go` (`go test ./...`) |
| Rust | `services/rust/fraud-signals/src/lib.rs` | inline `parity_with_python_reference` (`cargo test`) |

**Any threshold change must land in all four ports and regenerate the fixture.**

## Mesh integration

Registered as `fraud_signals` (`FRAUD_SIGNALS_URL`) in
`services/python/integration/mesh.py`; typed flows in `flows.py`
(`fraud_signal_app_scam`, `fraud_signal_mule`, …). Current consumers:

- **kyc-api** `/risk/assess` — APP-scam advisory when transfer context is
  present; the payee's mule score feeds `payee_mule_score` into the app-scam
  detector (cross-detector composition through the mesh)
- **land-verification** `/due-diligence` — issuance-anomaly check on the
  registering officer; `review`/`block` verdicts land as scored factors
- **onboarding-service** KYB — loan-stacking advisory keyed by CAC number;
  document-forgery verdicts feed `document_authenticity_score`

All integrations are advisory and fail-closed: an unreachable fraud-signals
service yields `{"status": "unavailable", "reason": ...}` blocks and never
moves the caller's own score or verdict.

## Deployment

`deploy/docker-compose.platform.yml` includes `fraud-signals` on :8900 with
`FRAUD_SIGNALS_URL` in the shared env anchor. Postgres is the source of
record — the platform has no SQLite fallback (tests boot a real embedded
PostgreSQL via pgserver). Schema: `database/20261030_fraud_signals.sql`
(also self-applied at boot).

## Shadow mode & backtesting (accuracy measurement)

The detectors are heuristic — their real-world precision/recall is only
knowable by measurement. Two tools close that loop:

- **Shadow mode** — `POST /api/v1/signals/shadow/{detector}` runs the full
  evaluation and appends a tamper-evident audit row tagged `mode='shadow'`,
  but does NOT record the triggering event (live history stays clean).
  Run detectors on production traffic in shadow for 4–8 weeks, then pull
  `GET /api/v1/signals/scores/{detector}?mode=shadow` for the score
  distribution and tune thresholds from observed data.
  Migration: `database/20261031_fraud_signals_shadow.sql`.
- **Backtest harness** — `backtest.py` replays labeled JSONL cases
  (`{detector, label: fraud|legit, payload, history, as_of?}`) and reports
  precision/recall/FPR at both bands, per detector and overall, with raw
  counts always shown. **Time anchoring:** windowed detectors evaluate
  history relative to "now" — recorded cases must carry `as_of` (ISO-8601)
  or be passed via `backtest(cases, as_of=...)` / `--as-of`, otherwise they
  score against the wall clock and drift (the report counts and warns on
  unanchored cases). `fixtures/backtest_cases.jsonl` (32 synthetic labeled
  cases, pinned to `as_of=2026-10-30T12:00:00Z`) gives the baseline:
  block-band recall 87.5%, review-band recall 100%, 0% FPR — on synthetic
  data only; replace with real labeled cases.

## Evasion surface (red-team register)

`tests/test_redteam_evasion.py` attacks every detector with a source-reading
adversary and asserts the outcome in two classes:

- **Resisted** — evading one factor still lands in review/block because
  others fire (e.g. sub-₦45k structuring evades the structuring factor but
  velocity + off-location still catch it)
- **Known gaps** — evasions that succeed today, each documented with the
  compensating control that would close it (e.g. distributed ghost accounts
  → biometric dedup; plausible ₦/ha subsidy claims → satellite NDVI
  cross-check)

These tests are the honest evasion register: if a change closes a gap, the
test is *moved* to the resisted class, never weakened.

### Gap closures (Round 21)

Three of the original gaps were closed in the detectors (all four language
ports + parity fixture updated together):

1. **SIM-swap 24h cliff** → SIM-age step-up: high-value transactions (≥ ₦100k)
   within 168h of a SIM change escalate (`sim_age_high_value_stepup`, 0.30).
   Closed further in Round 22 (below).
2. **Under-threshold mule fan-in** → sender-risk propagation: events may carry
   `counterparty_risk` (the sender's own score, annotated via the mesh); ≥3
   risky senders fires `high_risk_fan_in` (0.30). Closed further in Round 22.
3. **Slow insider issuance** → beneficiary-side + four-eyes:
   `beneficiary_issuance_burst` (≥3 certs to one beneficiary in 30d, 0.25) and
   `high_value_single_approval` (≥ ₦10M with one approver, 0.20). Residual:
   clean-beneficiary low-value dual-approved issuance — needs audit sampling.

### Gap closures (Round 22)

The two Round-21 residuals that were closable in code were closed (again in
all four language ports + parity fixture together):

1. **Post-swap cumulative drain** — the channel detector now sums ALL
   transactions since the SIM change (unparseable timestamps count toward
   the drain, fail-suspicious); ≥ ₦250k cumulative fires
   `post_swap_cumulative_stepup` (0.30). A fraudster dripping sub-₦100k
   amounts past the 24h cliff is caught once the drip total crosses ₦250k.
   Residual: patient drains below ₦250k total — needs per-tenant limits.
2. **Unannotated mule senders** — the service now self-enriches: incoming
   transfer events naming a `counterparty` without `counterparty_risk` are
   annotated from the latest stored eval score for that counterparty
   (`_enrich_counterparty_risk`). The detector stays pure; composition
   happens at the service layer. Residual: senders never previously scored
   remain unknown (cold start).
3. **No ML scoring** → the `behavioral` detector adds population-z outlier
   scoring: numeric payload metrics are z-scored against the subject's own
   stored history (min 10-point baseline, std floored against degenerate
   distributions); max z ≥ 3 → review factor (0.20), z ≥ 4.5 → block factor
   (0.35). It is honest about its limits: below the baseline it emits
   `history_unavailable` rather than fabricating a score.

### Gap closures (Round 29)

The twelve fraud types identified as uncovered in the coverage map were
closed as first-class detectors (all four language ports, pinned by the
47-case parity fixture — attack cases block at 0.75–1.0, legit cases clear
at 0.05):

1. **BEC / invoice redirection** (`bec`), 2. **first-party bust-out**
   (`bust_out`, longitudinal — complements loan_stacking's simultaneous
   variant), 3. **synthetic identity** (`synthetic_identity` — time
   arithmetic, not theft), 4. **procurement fraud** (`procurement` — split
   purchases computed in-detector over the 30d window), 5. **promo/referral
   abuse** (`promo_abuse`), 6. **TBML** (`tbml` — the payment looks clean
   while the invoice lies), 7. **insurance claims** (`insurance_claim` —
   provider collusion fan-out, staged-accident clusters), 8. **telco fraud**
   (`telco` — IRSF/SIM-box, Wangiri, subscription fraud), 9. **VAT carousel**
   (`tax_vat`), 10. **romance/pig-butchering** (`romance_scam` — money
   pattern only, protected attributes contractually excluded),
   11. **ad fraud** (`ad_fraud` — CTIT, SDK spoofing, empty conversions),
   12. **card/ATM/cheque** (`card_atm` — impossible travel via caller-fed
   speed, card testing, skimming clusters, kiting window).
13. **Deepfake / injection attacks on liveness** — deepfake forensics and
    challenge-response liveness already existed (Round 10, Lane L); the
    missing half was the camera-INJECTION lane, now added as
    `doc-verification/injection.py`: virtual-camera/encoder byte signatures,
    mid-sequence dimension changes, machine-regular capture timing,
    impossible challenge pace, caller-fed device attestation (Play
    Integrity / App Attest), and a pluggable remote model
    (`INJECTION_MODEL_URL`; `not_configured` when unset — never fabricated).
    Wired into `POST /api/v1/biometric/liveness/verify-frames`: hard
    evidence forces "spoof", soft evidence downgrades "live" to
    "inconclusive".

UI/UX: a Fraud Signals console (`frontend/src/pages/FraudSignalsConsole.tsx`,
nav "Fraud Signals") sources the detector list live from `GET /health`, runs
shadow-mode evaluations by default (enforce is an explicit opt-in), and shows
the per-detector shadow score distribution and tamper-evident audit-chain
verification.
