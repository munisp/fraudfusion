-- Round 52: transactional outbox + lakehouse export plumbing

-- Outbox: written in the SAME transaction as each state change, so the
-- analytics stream can never disagree with the operational record.
CREATE TABLE IF NOT EXISTS ff_outbox (
    seq          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id           TEXT NOT NULL UNIQUE,
    tenant_id    TEXT NOT NULL,
    event_type   TEXT NOT NULL,          -- e.g. gate.scan.admitted, voting.ballot_cast
    entity_id    TEXT,                   -- ticket/ballot/receipt/withdrawal id
    payload      JSONB NOT NULL,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ             -- NULL until the publisher confirms
);
CREATE INDEX IF NOT EXISTS idx_ff_outbox_unpublished
    ON ff_outbox (occurred_at) WHERE published_at IS NULL;

-- Incremental export watermark for the lakehouse jsonl landing zone
CREATE TABLE IF NOT EXISTS ff_lakehouse_exports (
    tenant_id   TEXT NOT NULL,
    sink        TEXT NOT NULL,           -- e.g. 'minio-jsonl'
    last_seq    BIGINT NOT NULL,
    exported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, sink)
);
