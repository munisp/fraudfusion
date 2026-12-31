-- Round 40: commerce-integrity completion — confidential whistleblowing,
-- digital escrow, unit-level product authentication, inventory counts,
-- insurance evidence bundles. Idempotent: safe to re-run.

-- Confidential whistleblowing. NO identity columns by design: the reporter
-- gets a one-time passphrase-derived access token (SHA-256 at rest) and can
-- check status without ever identifying themselves. Routing bypasses the
-- local supervisor chain (routed_to is a platform-level reviewer role).
CREATE TABLE IF NOT EXISTS ev_whistleblower_tips (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    category      TEXT NOT NULL,             -- theft|collusion|diversion|safety|other
    subject_area  TEXT NOT NULL,             -- gate|stockroom|finance|supplier|other
    body          TEXT NOT NULL,
    access_hash   TEXT NOT NULL,             -- sha256(passphrase); plaintext never stored
    status        TEXT NOT NULL DEFAULT 'new'
                  CHECK (status IN ('new','under_review','corroborated',
                                    'closed_unfounded','closed_actioned')),
    routed_to     TEXT NOT NULL DEFAULT 'integrity_reviewer',
    reviewer_note TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ev_tips_status ON ev_whistleblower_tips (tenant_id, status);
-- No index on access_hash lookups by tenant: status checks are by exact hash.

-- Digital escrow: conditional payments between buyer and seller.
-- funded -> released | refunded | disputed -> (released|refunded) via SoD.
CREATE TABLE IF NOT EXISTS ev_escrows (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    buyer_ref       TEXT NOT NULL,
    seller_ref      TEXT NOT NULL,
    amount_kobo     BIGINT NOT NULL CHECK (amount_kobo > 0),
    currency        TEXT NOT NULL DEFAULT 'NGN',
    condition_desc  TEXT NOT NULL,           -- e.g. "delivery confirmed by buyer"
    state           TEXT NOT NULL DEFAULT 'funded'
                    CHECK (state IN ('funded','released','refunded','disputed')),
    delivery_confirmed_at TIMESTAMPTZ,
    disputed_by     TEXT,
    dispute_reason  TEXT,
    resolved_by     TEXT,                    -- dispute resolver (SoD vs disputing party)
    idempotency_key TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_ev_escrows_state ON ev_escrows (tenant_id, state);

-- Unit-level product authentication: one code per physical unit.
-- verify_count > 1 on distinct fingerprints is the cloned-code signal.
CREATE TABLE IF NOT EXISTS ev_lot_units (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    lot_id        TEXT NOT NULL REFERENCES ev_lots (id),
    unit_code     TEXT NOT NULL,
    verify_count  INTEGER NOT NULL DEFAULT 0,
    first_verified_at TIMESTAMPTZ,
    last_verified_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, unit_code)
);
CREATE INDEX IF NOT EXISTS idx_ev_lot_units_lot ON ev_lot_units (lot_id);

-- Physical inventory counts vs system expectation (variance = investigation).
CREATE TABLE IF NOT EXISTS ev_inventory_counts (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    lot_id         TEXT NOT NULL REFERENCES ev_lots (id),
    counted_qty    BIGINT NOT NULL CHECK (counted_qty >= 0),
    expected_qty   BIGINT NOT NULL,
    variance       BIGINT NOT NULL,          -- counted - expected (negative = shrinkage)
    counted_by     TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Insurance evidence bundles: one immutable export per fraud case for a
-- claim (NextGen-ready schema). Hash-chained content for tamper evidence.
CREATE TABLE IF NOT EXISTS ev_evidence_bundles (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    case_ref      TEXT NOT NULL,
    bundle_json   TEXT NOT NULL,             -- canonical JSON evidence pack
    bundle_hash   TEXT NOT NULL,             -- sha256 of bundle_json
    compiled_by   TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, case_ref)
);
