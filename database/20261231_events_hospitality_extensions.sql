-- Round 39 extensions to the Events & Hospitality vertical:
-- atomic ticket transfer/replacement, re-entry + VIP lane control,
-- hospitality tabs/courier/terminal registry, lot traceability, and
-- payee-change callback records. Idempotent: safe to re-run.

-- Ticket assets: tier (general|vip) and transfer linkage.
ALTER TABLE ev_ticket_assets ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT 'general';
ALTER TABLE ev_ticket_assets ADD COLUMN IF NOT EXISTS replaced_by TEXT;
ALTER TABLE ev_ticket_assets ADD COLUMN IF NOT EXISTS transfer_of TEXT;

-- Gate scans: scan kind (first admission vs re-entry) and lane.
ALTER TABLE ev_gate_scans ADD COLUMN IF NOT EXISTS scan_type TEXT NOT NULL DEFAULT 'admission';
ALTER TABLE ev_gate_scans ADD COLUMN IF NOT EXISTS lane TEXT NOT NULL DEFAULT 'general';

-- Hospitality: guest tabs (folios) with limits bound to VERIFIED deposits.
CREATE TABLE IF NOT EXISTS ev_tabs (
    id                 TEXT PRIMARY KEY,
    tenant_id          TEXT NOT NULL,
    booking_ref        TEXT NOT NULL,
    deposit_kobo       BIGINT NOT NULL DEFAULT 0,
    deposit_verified   BOOLEAN NOT NULL DEFAULT FALSE,
    tab_limit_kobo     BIGINT NOT NULL DEFAULT 0,
    spent_kobo         BIGINT NOT NULL DEFAULT 0,
    status             TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, booking_ref)
);
CREATE TABLE IF NOT EXISTS ev_tab_charges (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    tab_id       TEXT NOT NULL REFERENCES ev_tabs (id),
    outlet       TEXT NOT NULL,               -- kitchen | minibar | bar | takeaway
    amount_kobo  BIGINT NOT NULL CHECK (amount_kobo > 0),
    description  TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ev_tab_charges_tab ON ev_tab_charges (tab_id);

-- Courier collection: paid order + nominated collector + single-use record.
CREATE TABLE IF NOT EXISTS ev_collection_records (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    order_ref      TEXT NOT NULL,
    order_paid     BOOLEAN NOT NULL,
    collector_name TEXT NOT NULL,
    items          TEXT NOT NULL,
    used_at        TIMESTAMPTZ,               -- NULL until collected
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, order_ref)
);

-- POS terminal registry: every terminal by serial + settlement account.
CREATE TABLE IF NOT EXISTS ev_pos_terminals (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL,
    serial              TEXT NOT NULL,
    settlement_account  TEXT NOT NULL,
    label               TEXT,
    registered_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, serial)
);

-- Product lot traceability: receive -> sell -> return -> isolate/recall.
CREATE TABLE IF NOT EXISTS ev_lots (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    product       TEXT NOT NULL,
    lot_code      TEXT NOT NULL,
    supplier_id   TEXT NOT NULL,
    qty_received  BIGINT NOT NULL CHECK (qty_received >= 0),
    qty_sold      BIGINT NOT NULL DEFAULT 0,
    qty_returned  BIGINT NOT NULL DEFAULT 0,
    qty_isolated  BIGINT NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active','isolated','recalled')),
    received_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, product, lot_code)
);

-- Payee-change callback records (BEC control): an on_hold payable can only
-- be approved after a callback with beneficiary_match = true.
CREATE TABLE IF NOT EXISTS ev_payee_callbacks (
    id                TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL,
    payable_id        TEXT NOT NULL REFERENCES ev_vendor_payables (id),
    verifier          TEXT NOT NULL,
    contact_source    TEXT NOT NULL,          -- must be 'on_file'
    beneficiary_match BOOLEAN NOT NULL,
    decision          TEXT NOT NULL,
    verified_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ev_callbacks_payable ON ev_payee_callbacks (payable_id);
