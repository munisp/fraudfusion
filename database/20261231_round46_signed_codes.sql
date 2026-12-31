-- Round 46: cryptographically signed codes (tickets & product units).
--
-- A signed code is FF1.<base64url payload>.<base64url Ed25519 signature>.
-- Forgery requires the tenant's private key; gate scanners and shoppers
-- verify OFFLINE with only the tenant's public key. The server-side check
-- additionally binds the code to live entity state (voided, refunded,
-- isolated lot), so a cryptographically valid code can still be refused.
--
-- Key rotation never strands outstanding codes: retired keys keep
-- verifying. Private keys are stored for the signing path; production
-- deployments should move them to a KMS/HSM (single seam: codes.py).

CREATE TABLE IF NOT EXISTS iv_signing_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    algo TEXT NOT NULL DEFAULT 'ed25519' CHECK (algo = 'ed25519'),
    public_key TEXT NOT NULL,              -- base64url raw 32-byte key
    private_key TEXT NOT NULL,             -- base64url raw 32-byte seed
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','retired')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Exactly one active signing key per tenant.
CREATE UNIQUE INDEX IF NOT EXISTS iv_one_active_signing_key
    ON iv_signing_keys (tenant_id) WHERE status = 'active';

-- Signed code material, issued once per asset and reused on every render.
ALTER TABLE ev_ticket_assets ADD COLUMN IF NOT EXISTS signed_code TEXT;
ALTER TABLE ev_lot_units ADD COLUMN IF NOT EXISTS signed_code TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS ev_ticket_assets_signed_code
    ON ev_ticket_assets (tenant_id, signed_code) WHERE signed_code IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ev_lot_units_signed_code
    ON ev_lot_units (tenant_id, signed_code) WHERE signed_code IS NOT NULL;
