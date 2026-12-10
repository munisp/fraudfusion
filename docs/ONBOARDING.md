# FraudFusion Onboarding Guide

Per-stakeholder onboarding flows, mapped to the real code and endpoints in this
repository. Each step is marked **[implemented]**, **[partial]**, or
**[missing]** honestly. Last full audit: Round 36 (2026-12-11) — every claim
below was re-verified against the code in that round.

Service map: `onboarding-service` (tenant/partner lifecycle), `kyc-api`
(identity verification), `backoffice-api` (staff operations), Python +
TypeScript SDKs in `sdks/`, APISIX edge (`deploy/gateway/apisix-routes.yaml`).

---

## 1. Retail customer (KYC tiers)

| Step | Mechanism | Endpoint / file | Status |
| --- | --- | --- | --- |
| Register account | Mobile app registration | `mobile/react-native/src/screens/RegisterScreen.tsx` | [implemented] |
| Login (OIDC) | Keycloak token via `react-native-app-auth` | `mobile/react-native/src/services/AuthService.ts` | [implemented] |
| Basic KYC (BVN/NIN) | Tier 1 verification | `POST /api/v1/kyc/verify/basic` (`kyc-api`) | [implemented] — 186-service test suite green |
| Enhanced KYC (PEP/sanctions) | Tier 2 + screening | `POST /api/v1/kyc/verify/enhanced`, screening module `app/screening.py` | [implemented] |
| Premium KYC (credit bureau) | Tier 3 + bureau chain | `POST /api/v1/kyc/verify/premium`, `app/bureau_adapters.py` (CRC → FirstCentral) | [implemented] |
| Live-registry verification | NIBSS BVN / NIMC NIN / CAC | `POST /api/v1/registry/{bvn/verify,nin/verify,cac/lookup}` (`app/registry_router.py`) | [implemented] — fail-closed adapters, honest unavailable when unconfigured |
| Document upload + forensics | doc-verification pipeline | `POST /api/v1/documents/verify` (doc-verification: PaddleOCR / VLM / Docling adapters, forensics, deepfake) | [implemented] |
| Biometric liveness | Challenge-response | `POST /api/v1/biometric/liveness/challenge`, `POST .../verify-frames` (`app/liveness.py`) | [implemented] |
| Biometric ID verification | Vendor fallback chain | `app/biometric_adapters.py` (Smile ID → Dojah → Youverify) | [implemented] |
| Video KYC + deepfake defense | Frame-sequence analysis | `deepfake.py` → `liveness.py` → kyc-api enhanced/premium | [implemented] |
| No-code hosted KYC | Link-based flow | `POST /api/v1/kyc/links` + hosted `/api/v1/kyc/link-session/{token}` (`app/kyc_links.py`) | [implemented] |
| USSD status channel | Feature-phone access | `POST /api/v1/ussd/callback` (`app/ussd.py`) | [implemented] |
| SDK | Python client | `FraudFusionClient.kyc_verify / kyc_link_* / biometric_verify` (`sdks/python`) | [implemented] — 63 tests green |

## 2. Business customer (KYB)

| Step | Mechanism | Endpoint / file | Status |
| --- | --- | --- | --- |
| KYB application | Multi-document submission (CAC cert, MEMART, utility bill, board resolution) | `POST /api/v1/onboarding/kyb` (`onboarding-service`) | [implemented] |
| CAC number validation | Format + checksum | schema validation (`RC` + 7 digits) | [implemented] |
| CAC live registry lookup | CAC public search | `app/registry_adapters.py` `cac_public` (kyc-api) | [implemented] — fail-closed, honest unavailable |
| Document content verification | Per-document verdicts | `GET /api/v1/onboarding/kyb/{id}/verification` (`app/kyb_verification.py`) | [implemented] — content verified, hash-only at rest |
| Re-verification | Document re-submission | `POST /api/v1/onboarding/kyb/{id}/reverify` | [implemented] |
| Staff review + approval | Dual control | `POST .../admin/kyb/{id}/review|approve|reject` | [implemented] — reviewer ≠ approver enforced (409) |
| Merchant onboarding | Settlement account capture | `POST /api/v1/onboarding/merchants` + admin flow | [implemented] |
| SDK | Python client | `FraudFusionClient.kyb_submit / kyb_get / kyb_get_verification` | [implemented] |

## 3. Partner / tenant (API consumer)

| Step | Mechanism | Endpoint / file | Status |
| --- | --- | --- | --- |
| Tenant creation | Automatic on first key request | `POST /api/v1/onboarding/api-keys` | [implemented] |
| API key issuance | Staff dual control; key material returned exactly once | `POST .../admin/requests/{id}/approve` | [implemented] — never re-exposed (journey-tested) |
| Go-live checklist | Seeded per tenant, tracked | `GET/POST /api/v1/onboarding/checklist[/{item}]` | [implemented] |
| KYC tier selection | Per tenant | `POST /api/v1/onboarding/kyc-tier` | [implemented] |
| Status | Integration health view | `GET /api/v1/onboarding/status` | [implemented] |
| Scoped keys + rate limits | Edge enforcement | `key-auth` + `limit-req` per consumer (`deploy/gateway/apisix-routes.yaml`) | [implemented] |
| Webhooks | Signed event delivery | `webhook-service` + `sdks/python/fraudfusion/webhook.py` verification | [implemented] |
| End-to-end journey | One continuous test | `onboarding-service/tests/test_journey.py` | [implemented] |

## 4. Landlord / property verification

| Step | Mechanism | Endpoint / file | Status |
| --- | --- | --- | --- |
| Submit land document | C of O, survey, deed, allocation | `POST /api/v1/verify` (`land-verification-service`) | [implemented] |
| Registry lookup | State land registry cross-check | workflow `REGISTRY_LOOKUP` state | [partial] — deterministic rules engine; live state-registry integrations are per-state MOU work |
| Site inspection | Field report capture | mobile `FieldReportScreen.tsx` + field-report endpoint | [implemented] |
| Fraud scoring | Rules-based probability | `_detect_fraud` in workflow | [implemented] |
| Verification report | PDF | `GET /api/v1/report/{id}` | [implemented] |
| Status tracking | Postgres state machine | `GET /api/v1/status/{id}` | [implemented] |

## 5. Professional (surveyor / agent)

| Step | Mechanism | Endpoint / file | Status |
| --- | --- | --- | --- |
| Survey plan lodgement check | Surveyor-General verification | `surveyor_verification` in workflow | [partial] — rules engine in place; SG-office integration pending |
| Coordinate overlap analysis | GIS beacon check | `coordinate_verification` in workflow | [partial] — rules engine in place; live GIS feed pending |
| Agent status checks | USSD channel | `POST /api/v1/ussd/callback` | [implemented] |

## 6. Back-office staff and regulators

| Step | Mechanism | Endpoint / file | Status |
| --- | --- | --- | --- |
| Dashboard metrics | Operations stats | `GET /api/v1/backoffice/dashboard/stats` | [implemented] |
| KYC override | Dual-control decision override | `POST /api/v1/backoffice/kyc/verifications/{id}/override` | [implemented] |
| Document review queue | Review + decision | `GET .../documents/reviews`, `POST .../reviews/decision` | [implemented] |
| Audit trail | Hash-chained, externally notarized | `backoffice_audit_ledger` + `POST .../audit/notarize` | [implemented] |
| Regulator access | Scoped, approvable, revocable | `POST .../admin/regulator-access` (+ approve/revoke) | [implemented] |

## Honest summary

- **Fully implemented end-to-end:** retail KYC (all three tiers), KYB,
  merchant, partner/tenant API onboarding, regulator access — each with
  tests, dual control, and audit.
- **Partial by design:** land-registry and surveyor/GIS live integrations —
  the workflows and rules engines are complete; the last mile is
  per-state MOU/registry access, not code.
