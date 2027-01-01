-- Round 64: trust layer for low-trust markets
-- USSD counters, transparency metrics, community trust agents.

-- Public-facing metric counters (bumped by public verify/pay/ussd paths;
-- the transparency dashboard reads these, never estimates).
CREATE TABLE IF NOT EXISTS ff_metrics (
    tenant_id  TEXT NOT NULL,
    metric     TEXT NOT NULL,
    n          BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, metric)
);

-- Community trust agents — POS agents, market-association heads, campus
-- reps. Known local people are the trust anchor in low-trust markets;
-- the platform gives them a verifiable public record instead of asking
-- anyone to trust a brand.
CREATE TABLE IF NOT EXISTS ev_trust_agents (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    name          TEXT NOT NULL,
    location      TEXT,
    phone_h       TEXT,             -- keyed HMAC, never raw
    status        TEXT NOT NULL DEFAULT 'active',  -- active | suspended
    enrolled_by   TEXT,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ev_trust_agents_tenant
    ON ev_trust_agents (tenant_id);

-- Agent-assisted verifications / endorsements (public scan counter)
CREATE TABLE IF NOT EXISTS ev_agent_attestations (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    agent_id    TEXT NOT NULL REFERENCES ev_trust_agents(id),
    kind        TEXT NOT NULL,      -- assisted_verify | endorsement
    subject_ref TEXT,               -- what was verified/endorsed
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ev_agent_attest_agent
    ON ev_agent_attestations (tenant_id, agent_id);

-- Escrow collection codes: buyer releases funds by presenting a signed
-- code at pickup; the seller's scan releases. Evidence binding for
-- market-collection buyer protection.
ALTER TABLE ev_escrows ADD COLUMN IF NOT EXISTS collection_code TEXT;
