-- ============================================================================
-- FraudFusion — AML feedback-loop tables (2026-11-02)
--
-- Closes the training-data gap: the lakehouse export (mlops/lakehouse/
-- export.py) reads aml_scored_transactions, and label ingest
-- (mlops/lakehouse/ingest_labels.py) reads investigator_decisions — but no
-- migration created either table. This migration makes the continuous
-- training loop (ml/train/continuous.py via mlops/cron/retrain.sh) run on
-- real platform data instead of only synthetic fixtures.
--
-- Column contract of aml_scored_transactions mirrors EXPORT_QUERY exactly:
-- the 16 ml-lane numeric features + 5 categoricals (raw, unscaled — serving
-- encodes at request time; training standardizes with preprocess.npz).
-- ============================================================================

CREATE TABLE IF NOT EXISTS aml_scored_transactions (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       TEXT NOT NULL DEFAULT 'default',
    transaction_id  TEXT NOT NULL,
    customer_id     TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    amount          DOUBLE PRECISION NOT NULL,
    currency        TEXT NOT NULL DEFAULT 'NGN',
    country_code    TEXT NOT NULL DEFAULT 'NG',
    transaction_type TEXT NOT NULL DEFAULT 'transfer',
    -- ml lane numeric features (raw, unscaled)
    log_amount DOUBLE PRECISION, hour DOUBLE PRECISION, dow DOUBLE PRECISION,
    is_month_end DOUBLE PRECISION, is_market_day DOUBLE PRECISION,
    amount_vs_sender_avg DOUBLE PRECISION, sender_txns_24h DOUBLE PRECISION,
    sender_unique_receivers_72h DOUBLE PRECISION, receiver_fanin_72h DOUBLE PRECISION,
    mins_since_last_txn DOUBLE PRECISION, device_emulator DOUBLE PRECISION,
    sim_swap_7d DOUBLE PRECISION, new_device DOUBLE PRECISION,
    cross_state DOUBLE PRECISION, cross_bank DOUBLE PRECISION, is_night DOUBLE PRECISION,
    -- categoricals
    channel TEXT, sender_bank TEXT, receiver_bank TEXT, sender_state TEXT, device_os TEXT,
    -- scoring lineage
    risk_score      DOUBLE PRECISION NOT NULL,
    model_mode      TEXT NOT NULL,          -- 'onnx' | 'rule_fallback'
    model_name      TEXT NOT NULL,
    model_version   TEXT NOT NULL,
    -- label: NULL until an investigator decides; never guessed
    is_fraud        BOOLEAN,
    label_source    TEXT,                   -- 'investigator' | NULL
    UNIQUE (tenant_id, transaction_id)
);
CREATE INDEX IF NOT EXISTS aml_scored_tx_created_idx
    ON aml_scored_transactions (created_at);
CREATE INDEX IF NOT EXISTS aml_scored_tx_customer_idx
    ON aml_scored_transactions (customer_id, created_at);
CREATE INDEX IF NOT EXISTS aml_scored_tx_unlabeled_idx
    ON aml_scored_transactions (is_fraud) WHERE is_fraud IS NULL;

-- Investigator feedback: the ONLY legitimate source of fraud labels.
-- exported_to_lakehouse flips once ingest_labels.py has merged the row.
CREATE TABLE IF NOT EXISTS investigator_decisions (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       TEXT NOT NULL DEFAULT 'default',
    transaction_id  TEXT NOT NULL,
    confirmed_fraud BOOLEAN NOT NULL,
    decided_by      TEXT NOT NULL,          -- analyst identity (Keycloak sub)
    decided_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    notes           TEXT,
    exported_to_lakehouse BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (tenant_id, transaction_id, decided_by)
);
CREATE INDEX IF NOT EXISTS investigator_decisions_pending_idx
    ON investigator_decisions (exported_to_lakehouse) WHERE NOT exported_to_lakehouse;

-- A decision back-fills the scored row's label atomically. INSERT or UPDATE
-- (a second analyst overturning the first via ON CONFLICT DO UPDATE) both
-- re-apply — the scored row must always reflect the latest decision.
CREATE OR REPLACE FUNCTION apply_investigator_decision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE aml_scored_transactions
       SET is_fraud = NEW.confirmed_fraud, label_source = 'investigator'
     WHERE tenant_id = NEW.tenant_id AND transaction_id = NEW.transaction_id;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS investigator_decision_apply ON investigator_decisions;
CREATE TRIGGER investigator_decision_apply
AFTER INSERT OR UPDATE ON investigator_decisions
FOR EACH ROW EXECUTE FUNCTION apply_investigator_decision();
