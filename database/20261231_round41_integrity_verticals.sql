-- Round 41: Integrity verticals — payroll registry, operator/policy
-- verification, procurement integrity, title & collateral registry, aid
-- distribution, credential verification.
--
-- Design invariants (control-and-evidence layer):
--  * one person, one identity, one active salary (ghost-worker control)
--  * operator must be licensed before policies/credentials are valid
--  * award decisions carry machine-computed collusion evidence
--  * a title's document hash is the only proof of authenticity; a pledged
--    title cannot secure a second loan
--  * aid money goes direct to the beneficiary's own registered wallet
-- All tables are tenant-scoped; money is kobo integers.

-- ---------------------------------------------------------------- payroll
CREATE TABLE IF NOT EXISTS iv_payroll_persons (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    person_ref TEXT NOT NULL,              -- external payroll reference
    identity_hash TEXT NOT NULL,           -- hash of NIN/BVN — never raw IDs
    full_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','retired','deceased','exited')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, identity_hash)      -- biometric/identity dedup
);
CREATE INDEX IF NOT EXISTS iv_payroll_persons_tenant ON iv_payroll_persons (tenant_id);

CREATE TABLE IF NOT EXISTS iv_payroll_employments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    person_id TEXT NOT NULL REFERENCES iv_payroll_persons (id),
    agency TEXT NOT NULL,
    role TEXT NOT NULL,
    salary_account_hash TEXT NOT NULL,     -- hashed salary account number
    monthly_kobo BIGINT NOT NULL CHECK (monthly_kobo > 0),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','suspended','terminated')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- One-person-one-salary invariant: a person may hold at most ONE active
-- employment across ALL agencies of the tenant (ghost-worker control).
CREATE UNIQUE INDEX IF NOT EXISTS iv_one_active_salary
    ON iv_payroll_employments (tenant_id, person_id) WHERE status = 'active';
-- One salary account pays exactly one person.
CREATE UNIQUE INDEX IF NOT EXISTS iv_one_account_one_person
    ON iv_payroll_employments (tenant_id, salary_account_hash) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS iv_payroll_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    period TEXT NOT NULL,                  -- e.g. '2026-12'
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft','verified','paid')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (tenant_id, period)
);

CREATE TABLE IF NOT EXISTS iv_payroll_lines (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES iv_payroll_runs (id),
    employment_id TEXT NOT NULL REFERENCES iv_payroll_employments (id),
    amount_kobo BIGINT NOT NULL CHECK (amount_kobo > 0),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','paid','blocked')),
    UNIQUE (run_id, employment_id)         -- nobody paid twice in a run
);
CREATE INDEX IF NOT EXISTS iv_payroll_lines_run ON iv_payroll_lines (run_id);

-- ------------------------------------------------- operator / policy trust
CREATE TABLE IF NOT EXISTS iv_operators (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    operator_type TEXT NOT NULL
        CHECK (operator_type IN ('insurer','investment','vendor','lender','ngo')),
    name TEXT NOT NULL,
    license_ref TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'licensed'
        CHECK (status IN ('licensed','suspended','revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, license_ref)
);

CREATE TABLE IF NOT EXISTS iv_policies (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    operator_id TEXT NOT NULL REFERENCES iv_operators (id),
    policy_code TEXT NOT NULL,
    holder_name TEXT NOT NULL,
    premium_kobo BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','lapsed','cancelled')),
    verify_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, policy_code)
);

-- ------------------------------------------------------------- procurement
CREATE TABLE IF NOT EXISTS iv_bidders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    beneficial_owners TEXT NOT NULL DEFAULT '',  -- comma-separated owner names
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS iv_tenders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    ref TEXT NOT NULL,
    title TEXT NOT NULL,
    budget_kobo BIGINT NOT NULL CHECK (budget_kobo > 0),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open','awarded','cancelled','completed')),
    winner_bid_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, ref)
);

CREATE TABLE IF NOT EXISTS iv_bids (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    tender_id TEXT NOT NULL REFERENCES iv_tenders (id),
    bidder_id TEXT NOT NULL REFERENCES iv_bidders (id),
    amount_kobo BIGINT NOT NULL CHECK (amount_kobo > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tender_id, bidder_id)          -- one bid per bidder per tender
);

CREATE TABLE IF NOT EXISTS iv_milestones (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    tender_id TEXT NOT NULL REFERENCES iv_tenders (id),
    seq INT NOT NULL,
    amount_kobo BIGINT NOT NULL CHECK (amount_kobo > 0),
    evidence_hash TEXT,                    -- proof of physical completion
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','evidence_submitted','released')),
    UNIQUE (tender_id, seq)
);

-- ------------------------------------------------------- titles/collateral
CREATE TABLE IF NOT EXISTS iv_titles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    title_ref TEXT NOT NULL,
    parcel_ref TEXT NOT NULL,
    owner_name TEXT NOT NULL,
    doc_hash TEXT NOT NULL,                -- sha256 of the registered document
    status TEXT NOT NULL DEFAULT 'valid'
        CHECK (status IN ('valid','revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, title_ref)
);

CREATE TABLE IF NOT EXISTS iv_collateral (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    title_id TEXT NOT NULL REFERENCES iv_titles (id),
    lender TEXT NOT NULL,
    loan_ref TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pledged'
        CHECK (status IN ('pledged','released')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, loan_ref)
);
-- A title can back at most ONE active loan (double-pledge control).
CREATE UNIQUE INDEX IF NOT EXISTS iv_one_title_one_loan
    ON iv_collateral (tenant_id, title_id) WHERE status = 'pledged';

-- --------------------------------------------------------------------- aid
CREATE TABLE IF NOT EXISTS iv_beneficiaries (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    identity_hash TEXT NOT NULL,           -- dedup against double registration
    full_name TEXT NOT NULL,
    program TEXT NOT NULL,
    wallet_ref TEXT NOT NULL,              -- the beneficiary's OWN wallet
    status TEXT NOT NULL DEFAULT 'verified'
        CHECK (status IN ('verified','suspended','exited')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, identity_hash)
);

CREATE TABLE IF NOT EXISTS iv_distributions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    program TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open','reconciled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS iv_distribution_lines (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    distribution_id TEXT NOT NULL REFERENCES iv_distributions (id),
    beneficiary_id TEXT NOT NULL REFERENCES iv_beneficiaries (id),
    amount_kobo BIGINT NOT NULL CHECK (amount_kobo > 0),
    paid_to_wallet TEXT NOT NULL,          -- must equal beneficiary wallet_ref
    status TEXT NOT NULL DEFAULT 'paid'
        CHECK (status IN ('paid','returned')),
    UNIQUE (distribution_id, beneficiary_id)
);

-- ------------------------------------------------------------ credentials
CREATE TABLE IF NOT EXISTS iv_institutions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'accredited'
        CHECK (status IN ('accredited','revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS iv_credentials (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    institution_id TEXT NOT NULL REFERENCES iv_institutions (id),
    credential_ref TEXT NOT NULL,
    holder_identity_hash TEXT NOT NULL,
    title TEXT NOT NULL,
    year INT NOT NULL,
    signature_hash TEXT NOT NULL,          -- institution-signed digest
    status TEXT NOT NULL DEFAULT 'issued'
        CHECK (status IN ('issued','revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, credential_ref)
);
