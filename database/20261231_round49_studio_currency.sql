-- Round 49: planner ticket studio + currency-grade serials
CREATE TABLE IF NOT EXISTS ev_templates (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    design      JSONB NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

-- Human-readable, check-digit serial on every ticket (banknote practice)
ALTER TABLE ev_ticket_assets ADD COLUMN IF NOT EXISTS serial_human TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS ev_one_serial_human_per_tenant
    ON ev_ticket_assets (tenant_id, serial_human) WHERE serial_human IS NOT NULL;
