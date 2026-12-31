-- Round 43: investment-scheme early warning (Ponzi / CBEX-class fraud).
--
-- A scheme is tracked whether or not its operator is licensed. The Ponzi
-- signature is computed from deposit/payout flows, not vibes:
--   payouts funded by later deposits (payout coverage < 1.0 while paying)
--   promised returns far above any lawful yield
--   deposit acceleration (growth spurts preceding collapse)
--   operator not present in the licensed registry
-- Risk verdicts: monitored / warning / critical / frozen.

CREATE TABLE IF NOT EXISTS iv_schemes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    operator_id TEXT REFERENCES iv_operators (id),  -- null = unregistered
    promised_return_pct NUMERIC(7,2),               -- e.g. 40.00 = 40%/period
    promised_period_days INT,
    status TEXT NOT NULL DEFAULT 'monitored'
        CHECK (status IN ('monitored','warning','critical','frozen')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS iv_scheme_flows (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    scheme_id TEXT NOT NULL REFERENCES iv_schemes (id),
    investor_ref_hash TEXT NOT NULL,                -- hashed investor ref
    kind TEXT NOT NULL CHECK (kind IN ('deposit','payout')),
    amount_kobo BIGINT NOT NULL CHECK (amount_kobo > 0),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS iv_scheme_flows_scheme
    ON iv_scheme_flows (scheme_id, occurred_at);
-- A flow is recorded exactly once: replays can't inflate or hide activity.
CREATE UNIQUE INDEX IF NOT EXISTS iv_scheme_flows_once
    ON iv_scheme_flows (tenant_id, scheme_id, investor_ref_hash, kind,
                        amount_kobo, occurred_at);

CREATE TABLE IF NOT EXISTS iv_scheme_assessments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    scheme_id TEXT NOT NULL REFERENCES iv_schemes (id),
    risk_score INT NOT NULL,                        -- 0..100
    signals JSONB NOT NULL DEFAULT '[]',
    verdict TEXT NOT NULL
        CHECK (verdict IN ('monitored','warning','critical','frozen')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
