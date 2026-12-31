-- Round 51: six adjacent verticals + gate-scanner geolocation & staff metadata

-- Gate scanner metadata: where the scan happened and who held the device
ALTER TABLE ev_gate_scans ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION;
ALTER TABLE ev_gate_scans ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION;
ALTER TABLE ev_gate_scans ADD COLUMN IF NOT EXISTS accuracy_m DOUBLE PRECISION;
ALTER TABLE ev_gate_scans ADD COLUMN IF NOT EXISTS staff_name TEXT;
ALTER TABLE ev_gate_scans ADD COLUMN IF NOT EXISTS staff_phone TEXT;

-- Optional venue geofence: scans outside the radius raise anomalies
ALTER TABLE ev_events ADD COLUMN IF NOT EXISTS venue_lat DOUBLE PRECISION;
ALTER TABLE ev_events ADD COLUMN IF NOT EXISTS venue_lng DOUBLE PRECISION;
ALTER TABLE ev_events ADD COLUMN IF NOT EXISTS geofence_m INT NOT NULL DEFAULT 0;

-- 1. Voting / AGM & delegate accreditation
CREATE TABLE IF NOT EXISTS va_elections (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    starts_at   TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS va_delegates (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    election_id  TEXT NOT NULL REFERENCES va_elections (id),
    delegate_ref TEXT NOT NULL,
    name_hash    TEXT NOT NULL,          -- sha256, never raw PII
    phone_hash   TEXT NOT NULL,
    credential_code TEXT,                -- signed FF1 code
    status       TEXT NOT NULL DEFAULT 'eligible' CHECK (status IN ('eligible','revoked')),
    voted_at     TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, election_id, delegate_ref)
);
CREATE TABLE IF NOT EXISTS va_ballots (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    election_id TEXT NOT NULL REFERENCES va_elections (id),
    delegate_id TEXT NOT NULL REFERENCES va_delegates (id),
    choice_hash TEXT NOT NULL,           -- ballot secrecy: hash only
    cast_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, election_id, delegate_id)   -- one vote, one credential
);

-- 2. Transport ticketing (park manifests / BRT-style)
CREATE TABLE IF NOT EXISTS tr_routes (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    origin      TEXT NOT NULL,
    destination TEXT NOT NULL,
    fare_kobo   BIGINT NOT NULL CHECK (fare_kobo >= 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS tr_trips (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    route_id      TEXT NOT NULL REFERENCES tr_routes (id),
    vehicle_plate TEXT NOT NULL,
    departs_at    TIMESTAMPTZ NOT NULL,
    capacity      INT NOT NULL CHECK (capacity > 0),
    status        TEXT NOT NULL DEFAULT 'boarding' CHECK (status IN ('boarding','departed','cancelled')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS tr_trip_tickets (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    trip_id      TEXT NOT NULL REFERENCES tr_trips (id),
    serial_human TEXT NOT NULL,
    fare_kobo    BIGINT NOT NULL,
    signed_code  TEXT,
    state        TEXT NOT NULL DEFAULT 'sold' CHECK (state IN ('sold','boarded','voided')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, serial_human)
);

-- 3. Pharma / FMCG product registry (consumer verify rides ev_lot_units codes)
CREATE TABLE IF NOT EXISTS ph_products (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    name         TEXT NOT NULL,
    regulator_no TEXT NOT NULL,          -- e.g. NAFDAC number
    manufacturer TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','recalled')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, regulator_no)
);

-- 4. School exam integrity
CREATE TABLE IF NOT EXISTS ex_exams (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    starts_at   TIMESTAMPTZ NOT NULL,
    capacity    INT NOT NULL CHECK (capacity > 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ex_candidates (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    exam_id      TEXT NOT NULL REFERENCES ex_exams (id),
    candidate_no TEXT NOT NULL,
    name_hash    TEXT NOT NULL,
    phone_hash   TEXT,
    admitted_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, exam_id, candidate_no)
);
CREATE TABLE IF NOT EXISTS ex_script_batches (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    exam_id      TEXT NOT NULL REFERENCES ex_exams (id),
    batch_key    TEXT NOT NULL,
    script_ids   JSONB NOT NULL,
    script_count INT NOT NULL,
    merkle_root  TEXT NOT NULL,
    sealed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, exam_id, batch_key)
);

-- 5. Market levy / revenue collection
CREATE TABLE IF NOT EXISTS mk_markets (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    lga         TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS mk_collectors (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    market_id  TEXT NOT NULL REFERENCES mk_markets (id),
    name_hash  TEXT NOT NULL,
    phone_hash TEXT NOT NULL,
    active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS mk_levy_receipts (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    market_id    TEXT NOT NULL REFERENCES mk_markets (id),
    collector_id TEXT NOT NULL REFERENCES mk_collectors (id),
    payer_ref    TEXT NOT NULL,          -- trader stall/ID ref, hash-only upstream
    amount_kobo  BIGINT NOT NULL CHECK (amount_kobo > 0),
    signed_code  TEXT NOT NULL,          -- FF1 signed receipt — unforgeable
    revoked      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_mk_receipts_market ON mk_levy_receipts (market_id);

-- 6. Warehouse & grain aggregation (dual-control withdrawals)
CREATE TABLE IF NOT EXISTS wh_warehouses (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    name          TEXT NOT NULL,
    location      TEXT NOT NULL,
    capacity_bags INT NOT NULL CHECK (capacity_bags > 0),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS wh_intakes (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    warehouse_id TEXT NOT NULL REFERENCES wh_warehouses (id),
    batch_key    TEXT NOT NULL,
    commodity    TEXT NOT NULL,
    grade        TEXT,
    bags         INT NOT NULL CHECK (bags > 0),
    bag_ids      JSONB NOT NULL,
    merkle_root  TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, warehouse_id, batch_key)
);
CREATE TABLE IF NOT EXISTS wh_withdrawals (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    warehouse_id TEXT NOT NULL REFERENCES wh_warehouses (id),
    bags         INT NOT NULL CHECK (bags > 0),
    reason       TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by  TEXT,
    status       TEXT NOT NULL DEFAULT 'requested' CHECK (status IN ('requested','approved','rejected')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at   TIMESTAMPTZ
);
