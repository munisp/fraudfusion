# RBAC Enforcement Matrix

Round 33, W7. Who can do what, where it is enforced, and the audit script
that keeps this document honest.

## Identity source

All services decode the same Keycloak JWT; realm roles land in
`realm_access.roles` → `Principal.roles`. There is no per-service user
database — a role change in Keycloak propagates on the next token.

## Role inventory

| Role | Meaning | Granted to |
|---|---|---|
| `admin` | Platform superuser (spare — every admin set includes it) | Platform team only |
| `billing_admin` | Invoice/issue/void, dunning runs, reconciliation report, API-key administration | Finance ops |
| `onboarding_admin` | Tenant KYB review, approval decisions | Onboarding staff |
| `backoffice_admin` | KYC overrides (dual-control), user session revocation | Backoffice leads |
| `backoffice_ops` | Document review queue, fraud alert triage, journey retries | Backoffice analysts |
| `tenant_user` (implicit) | Own-tenant operations: API keys, verifications, webhooks | Partner tenants |

## Enforcement points

| Service | Guard | Enforced on |
|---|---|---|
| billing-service | `principal.is_admin` → `billing_admin` \| `admin` (`app/auth.py`) | `/v1/billing/invoices/generate`, `/issue`, `/void`, `/dunning/run`, `/reconciliation`, API-key issue/rotate/revoke |
| onboarding-service | `ONBOARDING_ADMIN_ROLE` set (`app/auth.py`) | KYB review/approval endpoints |
| backoffice-api | `OPS_ROLES = {admin, backoffice_admin, backoffice_ops}` + dual-control on KYC overrides (`app/auth.py`) | all `/api/v1/backoffice/*` |
| kyc-api / doc-verification / others | Tenant-scoped principal; service-to-service internal tokens for `/internal/*` | tenant data access |
| Go services | `authcommon` middleware: `RequireRoles` aborts 403 with the required role list | per-route role lists |

## Hard rules (verified by tests)

1. **Dual control on KYC overrides** — an override needs a second admin's
   approval; self-approval is rejected (backoffice-api tests).
2. **Tenant isolation** — cross-tenant reads return 404 (not 403), so
   existence is not leaked (TestTenantIsolationSweep, backoffice-api).
3. **Internal endpoints** — `/internal/*` routes require the
   service-to-service token, never a user JWT.
4. **Fail-closed auth** — no service accepts an unsigned/expired token;
   JWT validation errors are 401, never downgraded to anonymous.

## Audit script

`scripts/audit_rbac.py` scans every FastAPI/Flask route declaration and Go
route registration and reports routes with NO visible auth dependency —
the "unguarded route" list. Run in CI; the expected-empty list is the
regression gate for W7.

```
python3 scripts/audit_rbac.py            # human report
python3 scripts/audit_rbac.py --strict   # exit 1 if unguarded routes found
```

Known intentional exemptions (health checks, version banners, and the
Paystack webhook — which authenticates via HMAC signature instead of JWT)
are allow-listed INSIDE the script so the gate stays meaningful.
