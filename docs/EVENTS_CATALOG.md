# FraudFusion Events Catalog

Round 33, W5. The canonical list of platform events, who emits them, who
consumes them, and the delivery guarantees. Two transports exist today —
this catalog covers both and states the consolidation direction.

## Transports

| Transport | Where | Purpose |
|---|---|---|
| Kafka/Redpanda topic `fraudfusion-events` | services/python/events-consumer/consumer.py | Durable event archive into Postgres `events_archive` (idempotent on topic+partition+offset) |
| Webhook push (`emit_event`) | land-verification-service `api/events.py` | Tenant-facing real-time notifications via webhook-service |

Consolidation direction: **domain events that tenants consume keep the
webhook path; platform-internal facts flow through the topic.** New events
must register in this catalog before shipping.

## Land vertical events (webhook path)

| Event type | Emitted when | Payload highlights |
|---|---|---|
| `parcel.registered` | A parcel record is created | parcel id, state, survey plan number |
| `parcel.conflict.detected` | Charting overlap found against another parcel | conflicting parcel ids, overlap area |
| `parcel.cleared` | All checks pass, deal gate opens | verification id, risk band |
| `parcel.objection.raised` | A party objects to a verification | objection reason, evidence refs |
| `parcel.evidence.anchored` | Evidence hash anchored | anchor hash, document refs |
| `dispute.opened` / `dispute.resolved` | Dispute lifecycle | dispute id, resolution |
| `dispute.sla.breached` | Dispute open beyond SLA | age, assignee |
| `revocation.opened` / `revocation.compensated` | Government revocation lane | gazette ref, compensation details |

## Billing events (internal)

| Event | Emitted when | Consumer |
|---|---|---|
| Usage metering flush | `POST /internal/usage` (service-to-service, idempotent) | billing-service rollups |
| Dunning transitions | `past_due` / `suspend_keys` actions | `billing_dunning_events` table (audit trail) |
| Settlement recorded | Paystack `charge.success` webhook (W4) | `billing_settlements` table → reconciliation report |

## Fraud-signals events

Detector evaluations in **enforce** mode write the event + audit row
(tamper-evident hash chain, verifiable via `/api/v1/signals/chain/{detector}`).
Shadow mode writes nothing — by design, so threshold tuning never pollutes
enforcement history.

## Guarantees

- **Idempotency**: events_archive dedupes on (topic, partition, offset);
  usage ingestion dedupes on idempotency_key; webhook settlements dedupe on
  (invoice_id, reference).
- **Honest degradation**: `emit_event` returns False and logs when
  `WEBHOOK_SERVICE_URL` is unset — the business operation succeeds, the
  notification is skipped, and the skip is observable in logs.
- **No silent drops**: every consumer write path has a conflict clause or a
  uniqueness constraint; replays are safe.

## Open consolidation item

Cross-vertical entity-risk propagation (W6) consumes these events to keep
the knowledge graph's entity risk scores current; that consumer is the
single place where land fraud signals meet payment fraud signals.
