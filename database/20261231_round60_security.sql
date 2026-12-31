-- Round 60: security hardening — outbox hash chain, payment holdback,
-- swap-report corroboration, gate device enrollment.

-- W2: signing keys gain a 'revoked' state (break-glass compromise path)
ALTER TABLE iv_signing_keys DROP CONSTRAINT IF EXISTS iv_signing_keys_status_check;
ALTER TABLE iv_signing_keys ADD CONSTRAINT iv_signing_keys_status_check
    CHECK (status IN ('active', 'retired', 'revoked'));

-- W3: tamper-evident hash chain over the outbox event stream
ALTER TABLE ff_outbox ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE ff_outbox ADD COLUMN IF NOT EXISTS event_hash TEXT;

-- W5: settlement holdback on cashless-venue payments
ALTER TABLE ev_payment_intents
    ADD COLUMN IF NOT EXISTS holdback_until TEXT;

-- W5: corroborated wrong-merchant reports (distinct reporter fingerprints)
CREATE TABLE IF NOT EXISTS ev_swap_reports (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    terminal_id  TEXT NOT NULL,
    merchant_id  TEXT NOT NULL,
    reporter_fp  TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ev_swap_reports_terminal
    ON ev_swap_reports (tenant_id, terminal_id);

-- W7: enrolled gate devices — only known devices fetch offline manifests
CREATE TABLE IF NOT EXISTS ev_gate_devices (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    label        TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'active',  -- active | suspended | wiped
    enrolled_by  TEXT,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT
);
CREATE INDEX IF NOT EXISTS ev_gate_devices_tenant
    ON ev_gate_devices (tenant_id);
