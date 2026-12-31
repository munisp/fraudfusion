# Disaster Recovery Drill Runbook

Round 33, W14. The quarterly DR drill. Every step has a pass criterion —
a drill without a verified restore is theatre.

## Scope

Postgres (all service schemas), Redpanda event topic, FalkorDB knowledge
graph, object storage (MinIO lakehouse). PITR backups are defined in
`deploy/kubernetes/backup-pitr.yaml`.

## RTO / RPO targets

| Tier | Services | RPO | RTO |
|---|---|---|---|
| 0 (money + identity) | ledger-command, billing-service, kyc-api | 5 min (PITR) | 1 hour |
| 1 (fraud decisions) | fraud-signals, detectors, aml-monitor | 15 min | 4 hours |
| 2 (everything else) | backoffice, intel, kg-qa, land, doc-verification | 1 hour | 24 hours |

## Drill procedure (quarterly, ~3 hours)

### Phase 1 — Backup freshness (15 min)
1. `kubectl exec` the PITR job's last completed backup; record the WAL-G
   backup name and its `finish_time`.
2. **Pass**: newest base backup < 24h old AND WAL archive continuous since.

### Phase 2 — Isolated restore (60 min)
3. Provision the DR namespace (`fraudfusion-dr`). Restore the base backup +
   WAL replay to a scratch Postgres instance.
4. Run the verification queries:
   - `SELECT count(*) FROM billing_invoices;` matches production count at
     backup time (± in-flight writes).
   - `SELECT count(*) FROM events_archive;` non-decreasing vs the last
     drill's record.
   - Ledger integrity: replay the hash chain on `ledger_journals` — the
     tamper-evident chain MUST verify on restored data.
5. **Pass**: row counts reconcile and the ledger hash chain verifies.

### Phase 3 — Service bring-up on restored data (45 min)
6. Point billing-service and kyc-api at the DR database (env override in
   the DR namespace only).
7. Smoke: `GET /health` on both; issue a test invoice; run a KYC verify
   against the sandbox registry.
8. **Pass**: invoice lifecycle works end-to-end on restored data.

### Phase 4 — Failback decision + teardown (30 min)
9. Record timings in the drill log (below). Teardown the DR namespace.
10. **Pass**: total Tier-0 restore time < RTO; gaps filed as tickets.

## Drill log

| Date | Backup age | Restore time | Hash chain | Tier-0 smoke | Result |
|---|---|---|---|---|---|
| _pending first drill_ | | | | | |

## Chaos notes

- The events consumer is replay-safe (idempotent on topic+partition+offset)
  — after a Redpanda loss, replaying the topic into a fresh archive is the
  documented recovery, and duplicates are absorbed.
- Webhook settlements dedupe on (invoice_id, reference) — Paystack webhook
  replays during an outage window cannot double-mark invoices.
