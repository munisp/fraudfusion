-- Round 34 (R5): no-code KYC links.
--
-- A partner with no integration generates a link; the customer completes a
-- hosted verification flow. The link carries everything needed to scope the
-- submission (tenant, level, expiry, usage cap); the raw token is shown
-- once at creation and stored SHA-256-hashed.
DO $$
BEGIN
    IF to_regclass('public.kyc_links') IS NULL THEN
        CREATE TABLE kyc_links (
            id            TEXT PRIMARY KEY,
            tenant_id     TEXT NOT NULL,
            -- SHA-256 of the raw token; the raw value is never stored.
            token_hash    TEXT NOT NULL UNIQUE,
            level         TEXT NOT NULL DEFAULT 'basic'
                          CHECK (level IN ('basic', 'enhanced', 'premium')),
            label         TEXT NOT NULL DEFAULT '',
            max_uses      INT NOT NULL DEFAULT 1 CHECK (max_uses > 0),
            uses          INT NOT NULL DEFAULT 0 CHECK (uses >= 0),
            expires_at    TIMESTAMPTZ NOT NULL,
            revoked_at    TIMESTAMPTZ,
            created_by    TEXT NOT NULL DEFAULT '',
            created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS kyc_links_tenant_idx ON kyc_links (tenant_id);
CREATE INDEX IF NOT EXISTS kyc_links_expiry_idx ON kyc_links (expires_at);
