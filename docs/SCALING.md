# National-Scale Architecture — FraudFusion (Round 36)

Target: every individual and business in the country — ~200M+ identities,
election/deadline-day bursts, thousands of concurrent partner institutions.

## 1. Stateless services, horizontal scale

All request-serving services are stateless (Postgres/Redis hold state), so
capacity is a replica count, not an architecture change.

- **HPA coverage (12 HPAs, `deploy/kubernetes/perf/hpa.yaml` +
  `hpa-identity-edge.yaml`):** identity edge (kyc-api 3–20, onboarding
  2–12), detector fleet (2–10), ledger (2–8), orchestrator (2–8),
  billing/intel/land (2–10).
- **Scale-up fast / scale-down gradual:** identity-edge HPAs double pods in
  30s during bursts (enrollment campaigns) but wait 5 minutes of calm before
  draining — no replica flapping, no thundering reconnects to Postgres.
- **Enforced correctness:** `scripts/check_autoscaling_readiness.py` (CI)
  proves every HPA targets a real Deployment and every CPU-utilization HPA
  has `resources.requests` (base or strategic-merge patch) — the two
  misconfigurations that make HPAs silently inert. It already caught and
  fixed a real drift: the ledger HPA targeted a non-existent
  `ledger-command` deployment (retargeted to `ledger-control-service`).
- **Availability during maintenance:** PDBs (`perf/pdb-identity-edge.yaml`)
  keep ≥1 pod per edge service through node drains; ledger ships
  maxUnavailable 0 + topology spread across nodes and zones.

## 2. Data layer

- **Postgres:** per-service roles (least privilege), partitioned hot tables
  in the high-volume services, per-service connection budgets
  (`DB_MAX_CONNS` via resources-patch) so a scaled-out fleet cannot
  overwhelm the primary. PgBouncer/pooler is the standard sidecar for the
  20-replica kyc-api ceiling.
- **Redis:** token introspection cache (`token_cache.py`) absorbs Keycloak
  lookups; rate-limit and idempotency state is Redis-backed.
- **Kafka:** event fan-out (screening, billing, webhooks) is partitioned by
  tenant — consumer-group scale-out is independent of API replicas.
- **TigerBeetle:** financial state machine handles the money path
  (see docs/ funds atomicity notes in the Round 36 report); it is
  deliberately single-writer — scaling is by batching, not replicas.

## 3. Edge

- APISIX (`deploy/gateway/apisix-routes.yaml`) terminates partner traffic
  with per-consumer rate limits — a misbehaving partner cannot consume the
  national capacity. Gateway itself scales independently (APISIX is
  stateless; etcd holds config).
- Edge `request-validation` rejects malformed load before it reaches
  services — cheap rejection is a scaling feature.

## 4. Load evidence

k6 suites in `deploy/perf/` (kyc, billing, land) run against staging before
each HPA baseline is finalized; the `KNOWN_GAPS` list in
`check_autoscaling_readiness.py` is the honest tracker of which services
still owe measured (not guessed) CPU requests.

## 5. What national scale does NOT change

- Fail-closed auth: under overload, auth failures are 503 (fail closed),
  never silent-allow.
- Honest-unavailable: a degraded vendor (NIBSS/NIMC/CAC/bureau) returns
  `unavailable` with reason instead of queue-fabricated successes.
- Backpressure: Kafka absorbs write bursts; API pods stay interactive.
