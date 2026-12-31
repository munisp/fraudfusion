-- Round 48: ticket fortification.
--  * transfer_lock_hours: planner-set cooling window before start time
--  * per_buyer_limit: anti-scalping cap (0 = unlimited)
--  * sale velocity spikes land in the existing network alert stream
--  * print-run provenance: every mint batch carries a merkle root over its
--    signed codes, verifiable against the batch manifest

ALTER TABLE ev_events
    ADD COLUMN IF NOT EXISTS transfer_lock_hours INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS per_buyer_limit INT NOT NULL DEFAULT 0;

ALTER TABLE ev_mint_batches
    ADD COLUMN IF NOT EXISTS merkle_root TEXT;
