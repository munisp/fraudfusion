-- Round 42: cross-vertical integrity network + external integration adapters.
--
-- The network layer finds fraud that no single vertical can see: the same
-- identity on a payroll AND an aid list, the same wallet across
-- beneficiaries, a bidder's beneficial owner sitting on the buyer's payroll.
-- Findings are persisted as deduped alerts (one per kind+entity, ever).
--
-- Adapters integrate external registries (NIN/BVN, NAICOM, SEC, land
-- authorities, exam bodies). They FAIL CLOSED: unconfigured or unreachable
-- sources yield verdict 'unavailable', never an assumed pass.

CREATE TABLE IF NOT EXISTS iv_network_alerts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL,                    -- e.g. identity_on_payroll_and_aid
    entity_key TEXT NOT NULL,              -- hashed entity the alert is about
    detail JSONB NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new','acknowledged','resolved')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, kind, entity_key)   -- one alert per finding, ever
);

CREATE TABLE IF NOT EXISTS iv_integration_sources (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL
        CHECK (kind IN ('nin_bvn','naicom','sec','land_authority','exam_body')),
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,                -- e.g. https://registry.example/api
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, kind)
);

CREATE TABLE IF NOT EXISTS iv_integration_verdicts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source_id TEXT NOT NULL REFERENCES iv_integration_sources (id),
    subject_hash TEXT NOT NULL,            -- hashed subject of the check
    verdict TEXT NOT NULL
        CHECK (verdict IN ('confirmed','rejected','unavailable')),
    response_hash TEXT,                    -- hash of the raw response (evidence)
    detail TEXT NOT NULL DEFAULT '',
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS iv_integration_verdicts_subject
    ON iv_integration_verdicts (tenant_id, subject_hash);
