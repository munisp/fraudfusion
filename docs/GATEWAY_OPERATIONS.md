# Gateway Operations — FraudFusion (Round 35)

How the APISIX edge is configured, secured, and kept honest. This document
applies two industry references to the platform: the API7 open-banking
integration guide (edge security patterns) and the Cashfree Payments API7
migration (GitOps management at scale).

## 1. Declarative GitOps workflow

Single source of truth: **`deploy/gateway/apisix-routes.yaml`** — every
route, its security plugins, and bootstrap consumers live in this file and
nowhere else. Nobody clicks routes into a dashboard.

| Stage | Command | Effect |
|---|---|---|
| PR pipeline (lint) | `gateway-sync -config deploy/gateway/apisix-routes.yaml -validate-only` | Validates the security contract; exit 1 on any violation |
| PR pipeline (drift) | `gateway-sync -config … -diff` | Lists declared routes missing on the live gateway; exit 2 on drift |
| Merge pipeline (apply) | `gateway-sync -config …` | Upserts all routes + consumers via the Admin API |
| Operator preview | `gateway-sync -config … -dry-run` | Prints the plan, changes nothing |

CI wrapper: `scripts/check_gateway_config.sh`. The Go test
`TestShippedConfigIsValid` also loads and validates the shipped file, so
`go test ./internal/apisix/...` is itself a config gate.

## 2. Edge security contract (enforced by the validator)

Every **public** route must carry:

1. **An auth plugin** — `key-auth` (partner/TPP credentials), or
   `openid-connect` / `jwt-auth` / `hmac-auth`.
2. **A rate limit** — `limit-req` / `limit-count` / `limit-conn`, keyed by
   `consumer_name` so tiers are per-partner.

**Documented exemptions** (`auth_exemption_reason`): a small class of public
routes — vendor callbacks like the Africa's Talking USSD endpoint — cannot
present consumer credentials. These must (a) state the reason in the config
(auditable in review), and (b) pin callers with `ip-restriction` plus an
in-service shared-secret check. The validator rejects an exemption without
`ip-restriction`.

## 3. Open-banking patterns applied

From the API7 open-banking guide, mapped onto FraudFusion:

| Pattern | Where |
|---|---|
| OAuth2/OIDC for staff/partner SSO | In-service via Keycloak (existing); `openid-connect` plugin available for routes that need edge validation |
| Tiered per-TPP rate limiting | `limit-req` with `key: consumer_name` on every partner route; tiers map to the billing usage tiers |
| Mandatory idempotency at the edge | `request-validation` requiring `Idempotency-Key` on money/identity-moving POSTs (`kyc-verify`, `billing-api`) — malformed or key-less requests die at the gateway, not in the service |
| mTLS for partner transport | Terminate at the load balancer / APISIX SSL object with client CA; cert expiry tracked per §5 |
| Compliance audit logging | `http-logger` to the log collector (configure per environment); the in-service hash-chained audit ledger + notarization covers mutation-level audit |
| Metrics for regulatory reporting | `prometheus` plugin on every route — see §5 |
| Data minimization | Public responses already carry no internal identifiers (enforced in-service + USSD no-PII contract); `response-rewrite` filters available where an upstream leaks |

## 4. Consumer management at scale (the Cashfree CDC pattern)

Cashfree's key lesson: routes/rides belong in Git (few, slow-changing);
consumers do **not** (many, fast-changing — theirs: 280,000).

FraudFusion mapping:

- **Routes** → this repo, declarative (above).
- **Consumers** → the platform's own API-key store (`kyc-api` self-service
  keys) is the system of record. The sync path is:

  ```
  API key created/rotated/revoked (kyc-api)
      → event (webhook-service event catalog)
      → consumer-sync worker
      → APISIX Admin API: PUT /apisix/admin/consumers/{key_id}
          plugins: key-auth {key: <secret ref>},
                   limit-count {per billing tier},
                   ip-restriction {if the partner pinned IPs}
  ```

  The client primitive (`Client.CreateConsumer`) and the declarative shape
  (`ConsumerSpec`) shipped in Round 35; the long-running worker is the one
  remaining piece and is a thin loop over the event stream. Secrets are
  referenced (`$secret://vault/…`), never materialized in config.

## 5. Metrics and certificates (regulatory reporting)

Gateway-level Prometheus metrics to alert and report on:

| Metric | Why |
|---|---|
| Route availability (2xx ratio) | SLA evidence (target ≥ 99.5%) |
| p50/p95/p99 latency per route | Performance regression + capacity |
| 4xx/5xx rate per route | Integration breakage vs. service faults |
| 429 count per consumer | Rate-limit violations; informs tier upsell and abuse detection |
| Auth failures (401/403) per route | Credential-stuffing signal |
| mTLS cert days-to-expiry | Expired partner certs break traffic silently — alert at 30/14/7 days |

## 6. Cashfree lessons adopted — and one deliberately not

Adopted: GitOps source of truth, lint/diff gates on PR, apply on merge,
consumer sync via events instead of config files, per-consumer rate limits
and IP allowlists, secret references instead of inline keys.

Deliberately not adopted: the API7 Enterprise commercial control plane.
FraudFusion already runs open-source Apache APISIX with etcd in-cluster
(`deploy/kubernetes/apisix.yaml`); the orchestrator + gateway-sync CLI give
the same declarative discipline without a per-traffic licensing model —
which matters for the platform's developing-market cost targets.
