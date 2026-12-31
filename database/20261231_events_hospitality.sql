-- Events & Hospitality vertical: ticketing-as-ledger-assets, gate
-- reconciliation, and vendor payment integrity.
--
-- Motivation (documented): Nigerian events/hospitality fraud patterns —
-- ticket refund fraud, wristband resale by insiders, guard/usher cartels,
-- fake payment receipts, fake vendor invoices. Every ticket is a unique
-- ledger asset with a tamper-evident chain-of-custody; every admission must
-- reconcile against a sold asset; every vendor payment requires KYB +
-- dual-control and never trusts a document as proof of payment.
--
-- Idempotent: safe to re-run.

-- A sellable event (concert, hospitality package, venue night).
CREATE TABLE IF NOT EXISTS ev_events (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    name            TEXT NOT NULL,
    venue           TEXT,
    starts_at       TIMESTAMPTZ,
    capacity        INTEGER NOT NULL CHECK (capacity > 0),
    status          TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open','closed','cancelled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ev_events_tenant ON ev_events (tenant_id);

-- Ticket assets: one row per ticket, unique, state machine enforced.
-- States: issued -> sold -> scanned | voided
--              sold -> refund_held -> refunded   (money path, dual-gated)
CREATE TABLE IF NOT EXISTS ev_ticket_assets (
    id                TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL,
    event_id          TEXT NOT NULL REFERENCES ev_events (id),
    serial            TEXT NOT NULL,
    state             TEXT NOT NULL DEFAULT 'issued'
                      CHECK (state IN ('issued','sold','scanned','voided',
                                       'refund_held','refunded')),
    owner_kyc_id      TEXT,             -- kyc-api subject id of the buyer
    unit_price_kobo   BIGINT NOT NULL CHECK (unit_price_kobo >= 0),
    idempotency_key   TEXT,             -- mint/sale idempotency
    sold_at           TIMESTAMPTZ,
    scanned_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_ev_tickets_event ON ev_ticket_assets (event_id, state);
CREATE INDEX IF NOT EXISTS idx_ev_tickets_owner ON ev_ticket_assets (tenant_id, owner_kyc_id);

-- Mint batches: one idempotency key per mint REQUEST (the batch), since the
-- per-ticket UNIQUE(tenant_id, idempotency_key) governs sales, not mints.
CREATE TABLE IF NOT EXISTS ev_mint_batches (
    tenant_id        TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    event_id         TEXT NOT NULL REFERENCES ev_events (id),
    ticket_ids       TEXT NOT NULL,           -- JSON array
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, idempotency_key)
);

-- Gate scans (offline-capable: gates sync batches later; reconciled here).
CREATE TABLE IF NOT EXISTS ev_gate_scans (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    event_id      TEXT NOT NULL REFERENCES ev_events (id),
    ticket_id     TEXT REFERENCES ev_ticket_assets (id),
    gate_id       TEXT NOT NULL,
    staff_id      TEXT NOT NULL,
    scanned_at    TIMESTAMPTZ NOT NULL,       -- gate-side clock
    synced_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    client_scan_id TEXT,                       -- offline dedup key from gate
    UNIQUE (tenant_id, client_scan_id)
);
CREATE INDEX IF NOT EXISTS idx_ev_scans_event ON ev_gate_scans (event_id);

-- Reconciliation anomalies raised by gate-vs-sales reconciliation.
-- Types: admission_without_sale | double_scan | scan_on_voided |
--        scan_on_refunded | refund_without_nonattendance
CREATE TABLE IF NOT EXISTS ev_recon_anomalies (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    event_id     TEXT NOT NULL REFERENCES ev_events (id),
    type         TEXT NOT NULL,
    ticket_id    TEXT,
    gate_id      TEXT,
    staff_id     TEXT,
    detail       TEXT,
    status       TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, event_id, type, ticket_id, gate_id)
);
CREATE INDEX IF NOT EXISTS idx_ev_anomalies_event ON ev_recon_anomalies (event_id, status);

-- Refunds: dual-gated money movement. A refund enters refund_held and is
-- released ONLY after reconciliation proves non-attendance. The reversal is
-- idempotent on (tenant, ticket) so a double refund is impossible.
CREATE TABLE IF NOT EXISTS ev_refunds (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    ticket_id       TEXT NOT NULL REFERENCES ev_ticket_assets (id),
    amount_kobo     BIGINT NOT NULL CHECK (amount_kobo >= 0),
    reason          TEXT,
    state           TEXT NOT NULL DEFAULT 'held'
                    CHECK (state IN ('held','released','denied')),
    requested_by    TEXT NOT NULL,
    decided_by      TEXT,
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, ticket_id)             -- one refund per ticket, ever
);
CREATE INDEX IF NOT EXISTS idx_ev_refunds_state ON ev_refunds (tenant_id, state);

-- Vendor payables (invoice payment integrity). A vendor must be KYB-verified
-- before it is payable; submission and approval are separated by role and
-- identity (SoD); payee account changes shortly before payment are flagged.
CREATE TABLE IF NOT EXISTS ev_vendor_payables (
    id                 TEXT PRIMARY KEY,
    tenant_id          TEXT NOT NULL,
    vendor_id          TEXT NOT NULL,         -- kyb_verification subject id
    vendor_kyb_status  TEXT NOT NULL,         -- must be 'verified' to pay
    invoice_ref        TEXT NOT NULL,
    amount_kobo        BIGINT NOT NULL CHECK (amount_kobo > 0),
    currency           TEXT NOT NULL DEFAULT 'NGN',
    payee_account      TEXT NOT NULL,         -- hashed/masked handle
    payee_changed_at   TIMESTAMPTZ,           -- last account-detail change
    state              TEXT NOT NULL DEFAULT 'submitted'
                       CHECK (state IN ('submitted','approved','paid',
                                        'rejected','on_hold')),
    submitted_by       TEXT NOT NULL,
    approved_by        TEXT,
    idempotency_key    TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (tenant_id, vendor_id, invoice_ref)  -- duplicate-invoice guard
);
CREATE INDEX IF NOT EXISTS idx_ev_payables_state ON ev_vendor_payables (tenant_id, state);

-- Payment attestations: the only accepted proof of payment is a settled
-- status event from the paying rail — never the invoice document.
CREATE TABLE IF NOT EXISTS ev_payment_attestations (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    payable_id   TEXT NOT NULL REFERENCES ev_vendor_payables (id),
    rail         TEXT NOT NULL,               -- e.g. nip, bank_transfer
    rail_ref     TEXT NOT NULL,
    settled_at   TIMESTAMPTZ NOT NULL,
    attested_by  TEXT NOT NULL,               -- webhook source id
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, rail, rail_ref)
);
