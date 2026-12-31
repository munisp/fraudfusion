-- Round 36 fix: ledger_outbox lease columns on fresh databases.
--
-- 20260822_financial_control_service_runtime.sql guards its ALTERs behind
-- to_regclass() because it predates the table's creation in the lexically
-- later 20260822_ledger_outbox_and_financial_close.sql — but nothing ever
-- re-ran the guard, so a fresh database applying migrations once, in order,
-- ended up with ledger_outbox MISSING leased_by / last_error / updated_at
-- and the lease-recovery index. The settlement dispatcher
-- (services/go/ledger-command/settlement_runtime.go) then fails at runtime
-- with SQLSTATE 42703. Caught by the Round 36 atomicity test run against a
-- freshly-migrated embedded PostgreSQL.
--
-- Idempotent: safe to apply over databases that already have the columns.

ALTER TABLE ledger_outbox
    ADD COLUMN IF NOT EXISTS leased_by VARCHAR(128),
    ADD COLUMN IF NOT EXISTS last_error VARCHAR(512),
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS ledger_outbox_lease_recovery_idx
    ON ledger_outbox (lease_expires_at) WHERE status = 'leased';

ALTER TABLE provider_settlement_events
    ADD COLUMN IF NOT EXISTS event_type VARCHAR(32) NOT NULL DEFAULT 'accepted',
    ADD COLUMN IF NOT EXISTS provider_reference VARCHAR(255),
    ADD COLUMN IF NOT EXISTS payload JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS provider_settlement_events_settlement_idx
    ON provider_settlement_events (tenant_id, settlement_id, occurred_at);

-- Same guard-skip class for financial close: the unique constraint, the
-- reopen columns, financial_close_events, and its immutability trigger were
-- all inside the to_regclass('financial_close_periods') guard and therefore
-- missing on fresh databases (found by
-- TestReconciliationAndFinancialClosePostgresIntegration).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'financial_close_periods_tenant_id_unique') THEN
        ALTER TABLE financial_close_periods
            ADD CONSTRAINT financial_close_periods_tenant_id_unique UNIQUE (tenant_id, id);
    END IF;
END $$;

ALTER TABLE financial_close_periods
    ADD COLUMN IF NOT EXISTS reopened_by VARCHAR(255),
    ADD COLUMN IF NOT EXISTS reopen_reason VARCHAR(1024),
    ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS financial_close_events (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    close_id UUID NOT NULL,
    event_type VARCHAR(32) NOT NULL CHECK (event_type IN ('requested','approved','reopened')),
    actor_id VARCHAR(255) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, close_id) REFERENCES financial_close_periods (tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS financial_close_events_audit_idx
    ON financial_close_events (tenant_id, close_id, occurred_at);

DROP TRIGGER IF EXISTS financial_close_events_immutable ON financial_close_events;
CREATE TRIGGER financial_close_events_immutable
    BEFORE UPDATE OR DELETE ON financial_close_events
    FOR EACH ROW EXECUTE FUNCTION prevent_financial_audit_mutation();
