-- Round 34 (R10): external notarization anchors for the audit hash chain.
--
-- The backoffice audit ledger is a tamper-evident hash chain, but a chain
-- verified only against itself can be rewritten wholesale by someone with
-- database write access. Anchoring the chain head to an external ledger
-- (e.g. Bitcoin via OpenTimestamps) each day bounds the rewrite window to
-- the time since the last anchor. This table records every anchor attempt
-- and its external reference.
DO $$
BEGIN
    IF to_regclass('public.audit_chain_anchors') IS NULL THEN
        CREATE TABLE audit_chain_anchors (
            id           BIGSERIAL PRIMARY KEY,
            tenant_id    TEXT NOT NULL DEFAULT 'default',
            -- Chain head (latest entry_hash) at anchoring time.
            chain_head   CHAR(64) NOT NULL,
            -- Entries covered by the chain at anchoring time.
            entry_count  BIGINT NOT NULL,
            -- Which external ledger holds the anchor ('opentimestamps',
            -- 'internal' for the no-external-ledger recording mode).
            ledger       TEXT NOT NULL,
            -- External reference (OTS calendar tx / receipt id / note).
            anchor_ref   TEXT NOT NULL,
            anchored_by  TEXT NOT NULL DEFAULT '',
            anchored_at  TIMESTAMPTZ NOT NULL DEFAULT now()
        );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS audit_chain_anchors_tenant_idx
    ON audit_chain_anchors (tenant_id, anchored_at DESC);
