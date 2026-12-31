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
