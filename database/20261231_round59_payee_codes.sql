-- Round 59: signed payee codes for cashless-venue payments (anti QR-swap)

CREATE TABLE IF NOT EXISTS ev_merchants (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    stall_ref   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, stall_ref)
);

-- A terminal is bound to one merchant and (optionally) one event/arena;
-- payee codes are venue-scoped through this binding.
ALTER TABLE ev_pos_terminals ADD COLUMN IF NOT EXISTS merchant_id TEXT
    REFERENCES ev_merchants (id);
ALTER TABLE ev_pos_terminals ADD COLUMN IF NOT EXISTS event_id TEXT;

-- Payment confirmations + wrong-merchant reports (the swap detector feed)
CREATE TABLE IF NOT EXISTS ev_payment_intents (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    terminal_id  TEXT NOT NULL,
    merchant_id  TEXT NOT NULL,
    amount_kobo  BIGINT CHECK (amount_kobo > 0),
    status       TEXT NOT NULL DEFAULT 'confirmed'
                 CHECK (status IN ('confirmed','reported_wrong_merchant')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ev_pay_intents_terminal
    ON ev_payment_intents (tenant_id, terminal_id);
