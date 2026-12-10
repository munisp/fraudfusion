# Secret Rotation Runbook

Round 33, W11. How each secret class rotates, how often, and what breaks
if you get the order wrong. ESO manifests: `deploy/kubernetes/external-secrets.yaml`.

## Rotation schedule

| Secret | Cadence | Blast radius if leaked | Rotation steps |
|---|---|---|---|
| `registry-credentials` (NIBSS/NIMC/CAC tokens) | 90 days, or on vendor notice | Live identity lookups — fraud exposure | 1. Request new token from vendor. 2. Write to Vault `fraudfusion/registries`. 3. ESO syncs (≤1h) or `kubectl annotate externalsecret registry-credentials force-sync=$(date +%s)`. 4. Rolling restart kyc-api + land-verification. 5. Verify `/api/v1/integrations/status` flips to available. 6. Revoke old token with vendor. |
| `billing-rails` paystack-secret-key | 90 days | Payment rail takeover | 1. Generate new secret in Paystack dashboard (both stay live briefly). 2. Vault write → ESO sync → restart billing-service. 3. Send a test webhook (HMAC verifies against the new secret). 4. Revoke the old key. |
| `billing-internal-token` | 90 days | Internal usage injection | Two-step: add the NEW token alongside the old in the service config, roll all callers, then remove the old. Never single-step this one. |
| `detector-db` postgres/redis passwords | 180 days | Data-plane access | 1. ALTER ROLE in Postgres/Redis with the new password. 2. Vault write → ESO sync → rolling restart. 3. Old credentials die with the role change. |
| Keycloak client secrets | 180 days | Token forgery within realm | Rotate in Keycloak admin → Vault → ESO → restart. |
| API keys (tenant-facing, `ffk_*`) | Tenant-initiated | Single tenant | Self-service: rotate endpoint (frontend: API Keys page). Old key dies immediately — warn tenants to deploy the new key first. |

## Rules that keep rotation safe

1. **Dual-validity window where the downstream allows it** (Paystack,
   internal token); single-step only where the old secret can be revoked
   AFTER the new one is verified live (registry tokens).
2. **Verify before revoke** — every rotation ends with a live check:
   integration status endpoint, a test webhook, a health check. Revoking
   first and checking later is an outage.
3. **No secrets in Git** — any secret material found in the repo is
   treated as compromised: rotate immediately, then scrub history.
4. **ESO is the only writer** — nobody `kubectl edit secret` in production;
   drift between Vault and the cluster is auto-corrected at the refresh
   interval, so manual edits don't stick anyway.

## If a secret is suspected compromised RIGHT NOW

Skip the schedule: vendor revocation first (stop the bleeding), then new
credential through Vault → ESO → restart → verify. File the incident with
timestamps; the billing dunning/audit tables are the forensic trail for
money-path secrets.
