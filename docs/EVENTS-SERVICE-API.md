# events-service API reference — Events & Commerce Integrity

FastAPI service on port **8950**. PostgreSQL only (fails fast without
`DATABASE_URL`). Auth on every route: `X-Internal-Token` (matches
`INTERNAL_API_TOKEN`; the service answers **503 on all routes until set**),
plus `X-Tenant-ID` and `X-Staff-Id` headers. All money in kobo (integers).

## Events, tickets & gate (Round 38–39)

| Route | Purpose |
|---|---|
| `POST /v1/events` | Create event (idempotent) |
| `POST /v1/events/{id}/tickets:mint` | Mint ticket batch (per-batch replay key) |
| `POST /v1/tickets/{id}:sell` | Sell exactly once; replay-safe |
| `POST /v1/tickets/{id}:void` | Void |
| `POST /v1/tickets/{id}:transfer` | Atomic retire + reissue to recipient |
| `POST /v1/refunds` | Request refund — held, one per ticket ever |
| `POST /v1/refunds/{id}:decide` | SoD decision; release requires zero gate scans |
| `POST /v1/gate/scans` | Offline batch scans, deduped by client scan ID, tier/lane-aware |
| `GET /v1/events/{id}/reconciliation` | Anomalies, per-gate/staff breakdown, refund baseline alert |

## Vendor payments & hospitality (Round 38–39)

| Route | Purpose |
|---|---|
| `POST /v1/vendors/payables` | Submit invoice — duplicate ref → 409 fraud warning |
| `POST /v1/vendors/payables/{id}:approve` | SoD approve; KYB gate; payee change → hold |
| `POST /v1/vendors/payables/{id}:callback` | Payee-change callback (on-file contact only) |
| `POST /v1/vendors/payables/{id}:attest` | Rail attestation — the ONLY path to 'paid' |
| `POST /v1/tabs`, `:charge`, `:verify-deposit` | Deposit-bound tabs shared across outlets |
| `POST /v1/collections`, `:use` | Single-use courier collections |
| `POST /v1/terminals`, `:verify` | POS registry + settlement-account check |
| `POST /v1/lots`, `:sell`, `:isolate`, `:trace` | Lot traceability |

## Commerce integrity (Round 40)

| Route | Purpose |
|---|---|
| `POST /v1/tips` | Anonymous tip — returns one-time passphrase |
| `POST /v1/tips/{id}:status` | 404-either-way status check |
| `GET /v1/tips`, `POST /v1/tips/{id}:update` | Integrity-reviewer queue |
| `POST /v1/escrows` | Fund escrow (idempotent) |
| `POST /v1/escrows/{id}:confirm-delivery` | Guarded release |
| `POST /v1/escrows/{id}:refund`, `:dispute`, `:resolve` | Guarded transitions, SoD resolution |
| `POST /v1/lots/{id}/units:mint` | Mint unit codes (lot-bounded) |
| `POST /v1/units:verify` | genuine / suspicious / not_our_product / stop_sale |
| `POST /v1/lots/{id}:count` | Inventory count with variance flag |
| `POST /v1/evidence-bundles`, `GET /v1/evidence-bundles/{id}` | Hash-stamped case bundles, integrity-on-read |

## Integrity verticals (Round 41)

| Route | Purpose |
|---|---|
| `POST /v1/payroll/persons`, `:status` | Identity-deduped persons; status events auto-terminate employment |
| `POST /v1/payroll/employments` | One active salary per person; one account per person |
| `POST /v1/payroll/runs`, `:pay` | Idempotent runs, unique per period, blocked lines never pay |
| `GET /v1/payroll/ghost-report` | Live ghost-worker anomaly report |
| `POST /v1/registry/operators`, `:status` | Licensed operators; revocation lapses whole book |
| `POST /v1/registry/policies`, `policies:verify` | Policy registry + public verification |
| `POST /v1/procurement/bidders`, `tenders`, `tenders/{id}/bids` | Bidders with beneficial owners, tenders, one-bid-per-bidder |
| `POST /v1/procurement/tenders/{id}:award` | Award with machine collusion evidence |
| `POST /v1/procurement/tenders/{id}/milestones`, `milestones/{id}:evidence`, `:release` | Evidence-gated disbursement ≤ award |
| `POST /v1/titles`, `titles:verify` | Hash-authenticity title registry |
| `POST /v1/collateral`, `:release` | One title = one pledged loan; re-verify at disbursement |
| `POST /v1/aid/beneficiaries`, `distributions`, `:pay`, `:reconcile` | Beneficiary-own-wallet-only distribution |
| `POST /v1/credentials/institutions`, `:status`, `POST /v1/credentials`, `credentials:verify` | Institution-signed credentials; revocation cascades |

## Signed codes (Round 46)

| Route | Purpose |
|---|---|
| `POST /v1/keys:ensure` / `:rotate` | Tenant Ed25519 signing key; rotation retires, never strands |
| `GET /v1/keys/public` | Public keys for offline gate/scanner verification |
| `POST /v1/tickets/{id}:code` | Issue signed QR payload (`FF1.<payload>.<sig>`), stable per ticket |
| `POST /v1/units:signed-code` | Signed payload for a product unit code |
| `POST /v1/codes:verify` | Online verify: signature + live state (admit / reject_voided / stop_sale / …) |

Forgery requires the tenant private key; offline apps need only the public key.
A photocopied QR still verifies cryptographically — and is caught by scan-count
and state binding.

## Network, adapters & scheme watch (Rounds 42–43)

| Route | Purpose |
|---|---|
| `POST /v1/network:sweep` | Cross-vertical pattern sweep (idempotent) |
| `GET /v1/network/alerts` | List alerts (`?status=new`) |
| `POST /v1/network/alerts/{id}:update` | acknowledge / resolve (resolved is terminal) |
| `POST /v1/integrations/sources` | Register external registry (one per kind) |
| `POST /v1/integrations:check` | Fail-closed registry check (never an assumed pass) |
| `POST /v1/integrations:history` | Verdict evidence trail per subject |
| `POST /v1/schemes` | Register investment scheme |
| `POST /v1/schemes/{id}/flows` | Record deposit/payout (frozen schemes reject) |
| `POST /v1/schemes/{id}:assess` | Ponzi-signature risk assessment (immutable) |
| `POST /v1/schemes:lookup` | Public verify-before-you-invest |

## Deploy

- Compose: `docker compose -f deploy/docker-compose.platform.yml up events-service` (port 8950)
- Kubernetes: `deploy/kubernetes/events-service.yaml` (namespace `fraudfusion-services`; set the two secret values first)
- Tests: `pytest services/python/events-service/tests` (102 tests, embedded PostgreSQL)

## Ticket fortification (Round 48)

| Route | Purpose |
|---|---|
| `POST /v1/tickets/{id}:live-code` | Rolling 2-minute signed presentation token (screenshot-proof) |
| `POST /v1/codes:verify-live` | Verify FF2 code: signature + freshness window + state |
| `GET /v1/events/{id}/manifest` | Signed valid/blocked roster — full offline gate authority |
| `POST /v1/events/{id}:controls` | Set transfer_lock_hours (0–720) and per_buyer_limit |
| `GET /v1/batches/{key}/provenance` | Merkle-rooted print-run provenance per mint batch |

## Ticket studio + currency-grade security (Round 49)

| Route | Purpose |
|---|---|
| `POST /v1/studio/templates` | Create design template (colors, tagline, footer) — replay-safe on name |
| `GET /v1/studio/templates` | List tenant templates |
| `GET /v1/tickets/{id}/qr.png` | PNG QR of the ticket's signed FF1 code |
| `GET /v1/events/{id}/print-sheet.pdf?batch_key=…&template_id=…` | Print-ready A4 sheet, 8 template-styled cards/page + merkle provenance page |
| `GET /v1/events/{id}/attendees.csv` | Door/marketing list export (ticket, serial, state, owner, price) |
| `POST /v1/codes:inspect` | Multi-layer inspection: serial arithmetic, registration, signature, live state, batch merkle provenance |
| `GET /v1/batches/{key}/serial-audit` | Banknote-run audit: serialized/valid/duplicate counts, audit_pass |

Currency practices applied: mod-97 check-digit human serials (`FF-XXXX-XXXX-XXXX-CD`,
offline-verifiable, assigned at mint), denomination binding (event + face value signed
into the FF1 payload — a code moved across events or re-priced rejects at verify),
serial continuity audits per print run, and one-call multi-layer inspection.

## Gate scanner app (Round 50)

`GET /gate` — dedicated scanner PWA page for event officials (no install; open in the
phone browser, add to home screen).

- Camera QR scanning (native BarcodeDetector; manual serial fallback with offline
  mod-97 check-digit verification)
- Online mode: verifies every scan via `POST /v1/codes:verify` / `:verify-live`
- Offline mode: "Download offline pack" caches `GET /v1/keys/public` + the event's
  signed manifest; Ed25519 signatures verified in-browser (WebCrypto), roster checked
  locally, FF2 freshness window enforced, local duplicate-admit tracking
- Scan recording is queued locally and synced to `POST /v1/events/{id}/gate:scan`
  when connectivity returns (idempotent on client_scan_id — retries are safe)
- `gate:scan` now accepts internal serial, human serial (FF-…), or ticket id
- `GET /v1/events` lists tenant events for scanner event selection
- Big ADMIT / DENY / warning screen with sound + haptics; general/VIP lane selector

## Adjacent verticals + scanner geolocation (Round 51)

Gate scans now carry device GPS (latitude/longitude/accuracy_m) and operator metadata
(staff_name, staff_phone). Events may set venue_lat/venue_lng/geofence_m — a scan
outside the fence still records but raises an `outside_geofence` anomaly (distance in
detail). The /gate scanner captures GPS continuously and attaches the freshest fix.

| Vertical | Routes | Core invariants |
|---|---|---|
| Voting / AGM | `POST /v1/elections`, `…/delegates`, `…/ballots`, `:revoke`, `…/tally` | One vote per credential (unique election+delegate), revoked credentials 403, hash-only ballots + hash-only PII |
| Transport | `POST /v1/routes`, `/v1/trips`, `…/tickets`, `:board`, `…/manifest` | Capacity hard stop, signed FF1 fare tickets with check-digit serials, board-once |
| Pharma / FMCG | `POST /v1/products`, `:recall`, `GET /v1/products:lookup` | Regulator-number registry, recall isolates matching lots, clone-pattern via unit verify counts |
| Exams | `POST /v1/exams`, `…/candidates`, `:admit`, `…/scripts:seal` | Hall admission once, capacity, merkle-sealed script batches (roster change on same key = 409 tamper evidence) |
| Market levy | `POST /v1/markets`, `…/collectors`, `…/receipts`, `…/collections` | Signed FF1 receipts, deactivated collectors cannot issue, inspector offline verify |
| Warehouse | `POST /v1/warehouses`, `…/intakes`, `…/withdrawals`, `…:decide`, `…/stock` | Merkle bag rosters, dual-control withdrawals (requester ≠ approver), no negative stock |

## Analytics pipeline: outbox -> stream -> lakehouse (Round 52)

Every state change that matters downstream writes to `ff_outbox` in the same unit of
work as the state change itself — the analytics stream can never disagree with the
operational record. Emitting today: tickets.minted, gate.scan.admitted (with GPS),
gate.anomaly.*, voting.ballot_cast, transit.ticket_sold/boarded,
markets.receipt_issued, warehouse.intake/withdrawal_*, exams.candidate_admitted/
scripts_sealed.

| Route | Purpose |
|---|---|
| `GET /v1/analytics/outbox` | Pending/total event counts |
| `POST /v1/analytics:publish` | Publish pending rows to Redpanda (`fraudfusion-events`); 503 honestly when no broker is configured — rows stay unpublished and retry next pass |
| `POST /v1/analytics:export` | Incremental jsonl export (`{out_dir}`), partitioned `<event_type>/<date>.jsonl` — the MinIO landing-zone layout the events-consumer FileTailSource and DuckDB/Spark reads expect |

Downstream: Redpanda topic -> events-consumer -> `events_archive` + weekly aggregates
(intel service); jsonl export -> MinIO lakehouse bucket for ad-hoc analytics.

## Middleware wiring + AI/ML detection (Rounds 53-54)

Gateway: events-service is now routed in deploy/gateway/apisix-routes.yaml —
gate:scan (100/s), codes:verify* (60/s) and products:lookup are partner-facing with
key-auth + limit-req; the staff surface (/api/v1/*) is internal with edge rate
limits, Keycloak OIDC in-service. Contract enforced by the gateway-sync validator.

Workflows (Temporal-ready activities in app/workflows.py, also cron-callable via
POST /v1/workflows:run): refund SLA watch, stale withdrawal escalation, scheme
freeze review — each escalation lands in the outbox, so dashboards see them.

AI/ML/CV/LLM surface:

| Route | Capability |
|---|---|
| `POST /v1/tickets/{id}:verify-frame` | CV screen-recapture detection — FFT peak-share (moiré) + glare; CPU-only numpy/PIL, no model download |
| `GET /v1/analytics/gates/{event_id}/anomalies` | Robust z-score (median/MAD) per-gate scan-rate outliers — learned baselines, not static thresholds |
| `GET /v1/analytics/markets/{id}/collector-anomalies` | Same scorer for levy collectors |
| `POST /v1/analytics/rings:detect` | Collusion rings: one account claimed across payroll + aid + vendor payables, components of 3+ identities emitted as network.ring_detected |
| `GET /v1/schemes/{id}/collapse-risk` | Holt trend + payout-coverage collapse probability (honestly labelled heuristic v1 until labeled collapses exist) |
| `POST /v1/tips/{id}:triage` | LLM extraction (Ollama, EN/Pidgin/Yoruba/Hausa/Igbo) — names/orgs hashed before storage; 503 fail-closed with no model |

## Next-wave detection innovations (Round 56)

| Route | Innovation |
|---|---|
| `POST /v1/tips:dedup-scan` | Simhash near-duplicate tip clustering — coordinated astroturf and double-reporting |
| `GET /v1/analytics/refund-abuse` | Per-buyer refund-share scoring (>=50% refunded, 2+ refunds) |
| `GET /v1/analytics/markets/{id}/seasonal` | Day-of-week baseline collections; shortfall judged against its weekday's history (median/MAD) |
| `GET /v1/analytics/gates/{id}/impossible-travel` | Same staff scanning at points >120 km/h apart — shared credentials or spoofed scanner |
| `GET /v1/analytics/transit/leakage` | Routes boarding passengers with zero collected fares |

## Middleware consistency (Round 55)

Gateway coverage is now complete for every public-facing service: events-service,
kyc-api, billing-service, aml-monitor, land-verification, intel-service,
doc-verification, onboarding-service, backoffice-api (staff-only). doc-verification
(PaddleOCR + VLM + docling + deepfake + liveness, fail-closed adapters) is now
deployable: Dockerfile + deploy/kubernetes/doc-verification.yaml + /api/v1/docs/*
route. Mojaloop and OpenAppSec are NOT part of this platform (no references in the
codebase) — payment switching stays with the core-banking lane.

## Middleware consistency enforcement (Round 57)

Consistency is now enforced by tests (test_round57_middleware_consistency.py), not prose:
every service with a Dockerfile must have a k8s manifest (or be covered by the
collective python-detectors.yaml); every public-facing service must be APISIX-routed;
every public route must carry auth + rate limit unless it documents an
auth_exemption_reason; every workflow in temporal-workflows.yaml must map to a real
registered activity.

Gaps closed this round: k8s manifests for backoffice-api, events-consumer,
webhook-service, kg-qa, fraud-signals; privileged-route guard — imports, refund
decisions, withdrawal decisions, workflow runs, analytics publish/export now require
X-Staff-Role: manager|admin (403 otherwise) as the pre-Permify enforcement layer;
scripts/run_workflows.py executes temporal-workflows.yaml via POST /v1/workflows:run
as the honest bridge until the Temporal worker binds the activities.

## Public verdict page (Round 58)

`GET /verify?code=FF1.…` — public, token-free page that renders the SERVER's verdict
(GENUINE / ALREADY USED / REFUNDED / VOID / COUNTERFEIT), never the QR's own content —
closing the "fake poster QR" phishing pattern. Backed by `GET /v1/public/verify`,
which reads the tenant from the signed payload (attacker input can't steer the lookup:
a forged payload fails signature verification anyway). Rate limiting is the edge's job.

## Signed payee codes (Round 59)

Cashless-venue anti-QR-swap: a printed QR is just a carrier — trust comes from the
signature plus SERVER-rendered merchant identity, never the sticker.

- `POST /v1/merchants` {name, stall_ref} — register a trader (replay-safe per stall).
- `POST /v1/terminals/{id}:bind` {merchant_id, event_id} — bind a POS terminal to a
  merchant + event; only bound terminals can issue payee codes (409 otherwise).
- `POST /v1/terminals/{id}:payee-code` → {payee_code: "FF1.…"} — Ed25519-signed code
  whose payload pins {tenant, terminal, merchant, event}; a swapped/reprinted sticker
  can't forge it.
- `GET /v1/public/pay?code=FF1.…` — token-free lookup: verifies the signature, rejects
  forged/non-payee codes, rejects venue mismatch (payload event ≠ terminal's current
  event), and returns the merchant name/stall rendered by the server.
- `GET /pay?code=…` — payer confirmation page: merchant name in large type (green
  "payee_ok" / red "DO NOT PAY"), amount confirm, and a "not the merchant I expected"
  report button.
- `POST /v1/public/pay/confirm` — records a confirmed payment intent.
- `POST /v1/public/pay/report-wrong-merchant` — payer fraud report; emits
  `payments.wrong_merchant_report`.
- `GET /v1/events/{id}/swap-alerts` — staff view: terminals with wrong-merchant
  reports, i.e. suspected QR-swap fraud.

Tests: `tests/test_round59_payee_codes.py` (6) — server-rendered name, unbound 409,
venue mismatch reject, forged code reject, confirm + report + alert count, page served.

## Round 60 — security hardening (red-team closure)

Seven attack-surface closures, each test-backed:

1. **Verified staff identity (W1)** — `POST /v1/identity/token` issues HMAC-signed
   `ffid.` tokens (claims: staff_id, role, tenant, exp). `_privileged`/`_staff`
   now trust the signed token; raw `X-Staff-Role` headers work only with
   `FF_DEV_HEADER_AUTH=1` (dev/test). A route that ever bypasses the gateway no
   longer hands admin to anyone who can set a header.
2. **Key revocation (W2)** — `POST /v1/keys/{id}:revoke` (privileged) break-glass
   kills a compromised signing key; every code it signed fails verification.
   Rotation (retired keys keep verifying) unchanged.
3. **Outbox hash chain (W3)** — every event is sha256-chained to its predecessor;
   `GET /v1/outbox/verify-chain` (privileged) detects injection, tampering and
   mid-stream deletion in one pass. Protects every downstream detector from
   analytics poisoning. (Tail-deletion needs an external checkpoint anchor —
   documented limitation.)
4. **Public-oracle rate limiting (W4)** — in-process sliding window (default
   30/min per source IP, `FF_PUBLIC_RATE_LIMIT`) on /v1/public/verify,
   /v1/public/pay, /verify, /pay. Mass code enumeration dies with 429 even with
   no gateway in front.
5. **Settlement holdback + corroborated swap reports (W5)** — confirmed payments
   carry `holdback_until` (default 24h, `FF_MERCHANT_HOLDBACK_HOURS`);
   `GET /v1/settlement/ready` (privileged) is the only settleable view, so
   fly-by-night merchants can't collect-and-vanish. Wrong-merchant reports are
   fingerprinted (keyed HMAC of source) and corroboration-counted: 1 distinct
   reporter = "unverified", 2+ = "confirmed" — a rival can't smear a merchant
   with a report flood.
6. **HMAC-keyed PII hashing (W6)** — `app/pii.py`: staff phone numbers (and any
   low-entropy identifier) stored/exported as keyed HMAC-SHA256
   (`FF_PII_HMAC_KEY`), not bare sha256 — dictionary-attack resistance for the
   lakehouse path.
7. **Gate device enrollment + manifest key pinning (W7)** —
   `POST /v1/gate/devices` (privileged) enrolls devices; once a tenant adopts
   enrollment, manifests ship only to known active devices (`X-Device-Id`),
   and `POST /v1/gate/devices/{id}:status` suspends/wipes lost phones. The
   scanner pins the tenant's verification keys at first offline-pack download
   and REFUSES later packs that offer no previously pinned key (manifest
   poisoning via hostile venue Wi-Fi).

Tests: `tests/test_round60_security.py` (19). Suite: 226/226.

## Round 61 — native multi-language verifiers (offline trust at the edge)

Gateways, POS apps and partner backends can now verify FF1/FF2/FFM signed
codes WITHOUT calling the platform — identical trust rules in three
languages, all validated against one golden vector set
(`sdks/testvectors.json`, generated by the Python signer):

- **TypeScript** — `sdks/typescript/src/codes.ts` (`verifySignedCode`,
  `manifestVerdict`): zero-dependency WebCrypto Ed25519, Node 18+ and
  browsers. Exported from the SDK index. 107/107 SDK tests green.
- **Go** — `sdks/go/codes` (`Verify`, `ManifestVerdict`): standard-library
  `crypto/ed25519` only, typed errors (`ErrUnknownKey`, `ErrRevokedKey`,
  `ErrBadSignature`, `ErrStaleLiveCode`). `go test` green.
- **Rust** — `services/rust/ff-verify` (`verify`, `manifest_verdict`):
  `ed25519-dalek` `verify_strict`, `thiserror` typed errors, ready to link
  into the rust-gateway edge filter. `cargo test` 7/7 green.

All three enforce: unknown key id → reject, revoked key → reject,
signature mismatch → reject, FF2 outside its 120s window → reject,
manifest roster admits/blocks exactly as the online service does.

## Round 62 — verify-before-proxy edge filter (rust-gateway)

The Rust ff-verify crate is now live in the storage gateway
(`implementations/storage/rust-gateway/src/edge_verify.rs`):

- `POST /edge/v1/verify` {code} — standalone FF1/FF2/FFM verification at the
  edge; revoked-key codes answer 410 Gone, forgeries 403.
- `GET /edge/v1/keys` — which signing keys this edge currently trusts.
- `GET /edge/v1/gated/*key?code=FF1.…` — verify-before-proxy: the object is
  served only when the signed code verifies; manifest codes gate by roster
  membership. Forged/expired codes never reach the storage backend.
- Keys load from `FF_VERIFY_KEYS_JSON` or `FF_VERIFY_KEYS_FILE`; no keys →
  /edge routes answer 503 (honest-unavailable, never a silent pass).

Tests: 4 new edge-filter tests against the golden vectors (20/20 crate green).

## Round 63 — consumer offline verifier PWA

Anyone can now verify a FraudFusion code on their own phone, offline:

- `GET /verifier` — installable PWA (standalone display, service worker).
  Camera scanning (BarcodeDetector) or paste-a-code. Verdicts are computed
  ON-DEVICE from the tenant's public verification keys (WebCrypto Ed25519):
  COUNTERFEIT / DO NOT TRUST (revoked key) / STALE CODE (FF2 screenshot) /
  GENUINE — never trusting the QR's own content. When online it also checks
  live state (already used / refunded / voided) via /v1/public/verify.
- `GET /v1/public/keys?tenant=…` — public key distribution for offline
  verifiers (publishing PUBLIC keys is the point of asymmetric crypto);
  statuses included so revoked keys propagate. Rate limited.
- `/verifier-sw.js` — cache-first app shell; network-first key fetch so
  revocations reach devices fast, cached keys as offline fallback; live
  verification calls never cached.
- Tenant is auto-discovered from the first scanned code; keys persist in
  localStorage so the verifier works with zero connectivity afterwards.

Tests: `tests/test_round63_verifier_pwa.py` (8). Suite: 234/234.

## Round 64 — trust layer for low-trust markets

Six features closing the consumer+merchant trust gaps (Nigeria-first):

1. **USSD channel** (`POST /v1/ussd`, Africa's-Talking-style): feature-phone
   users verify tickets/products/payees, payment receipts (fake-alert
   defense), and merchant standing via plain-text menus. Every lookup feeds
   the transparency metrics and outbox.
2. **Transparency dashboard** (`GET /v1/public/transparency`): live counts —
   verifications served, frauds blocked, escrow value protected, merchants
   active/suspended, swap reports, trust agents. Counters bumped by the code
   paths that did the work; no estimates.
3. **Merchant reputation ledger** (`GET /v1/public/merchants/{id}/reputation`):
   0–100 score computed live from operational records and hash-chained
   events — verified payments, clean escrows, corroborated-only fraud
   deductions. Uncorroborated smears never dent a merchant.
4. **Buyer-protection escrow, collection codes**: `POST
   /v1/escrows/{id}:collection-code` issues an FF1 code bound to escrow id +
   amount; `POST /v1/escrows:release-with-code` verifies signature AND
   binding then runs the guarded release. Forged codes get 403, money stays
   funded.
5. **Community trust agents** (`POST /v1/agents` privileged; public
   `:attest` + `GET /v1/public/agents/{id}`): POS agents / market heads get
   a verifiable public trust card — assisted verifications, endorsements.
   Phones stored as keyed HMAC, never raw.
6. **Local-language verifier**: the /verifier PWA now speaks English,
   Naija Pidgin, Hausa, Yorùbá and Igbo (verdict titles + tagline),
   persisted per device.

Tests: `tests/test_round64_trust.py` (13). Suite: 247/247.

## Round 65 — world-class UI/UX + WhatsApp channel

**WhatsApp** (`GET/POST /v1/whatsapp`, Cloud API webhook): verify codes,
receipt checks (fake-alert defense), merchant standing with trust score,
agent trust cards, menu fallback. Status callbacks safely ignored; webhook
handshake honors FF_WHATSAPP_VERIFY_TOKEN when set. Every lookup feeds
metrics + outbox like USSD.

**Unified design system** across consumer surfaces: shared tokens
(deep green #0C2A21 / gold accent #B08D3E, glass cards, verdict rings,
large-type verdicts, gradient CTAs, haptic-friendly press states) applied
to /verify and /pay rebuilds; /verifier PWA and /transparency match.

**Transparency page** (`GET /transparency`): public dashboard rendering the
live metrics API — trust through radical visibility.

**Native mobile**: new `VerifyCodeScreen` (React Native) + public
`VerificationService` (logged-out verification by design — a buyer
verifying a ticket must not need an account), registered as a Verify tab.
4+3 jest tests; full RN suite 51/51. NOTE: the repo's global 100% coverage
gate and FieldReportScreen tsc errors are PRE-EXISTING (61.8% baseline
without our screen; our screen is 100% statements/lines).

**Fix folded in**: /v1/public/pay now returns merchant_id — without it the
/pay page's confirm flow could not function.

Tests: `tests/test_round65_channels_ui.py` (10). Suite: 257/257.
