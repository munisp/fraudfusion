-- Round 33 (W4): billing settlement reconciliation.
--
-- The monetization loop (usage -> rating -> invoice -> Paystack checkout ->
-- webhook -> paid) previously trusted the webhook's reference alone: any
-- charge.success with a matching invoice id marked the invoice paid, even
-- if the settled amount was short. This migration adds the settlement
-- evidence table: every Paystack charge.success is recorded with the
-- amount Paystack reports, and the invoice is only marked paid when the
-- settled amount covers the invoice total. Mismatches are recorded here
-- for analyst review instead of being silently accepted.

DO $$
BEGIN
    IF to_regclass('public.billing_settlements') IS NULL THEN
        CREATE TABLE billing_settlements (
            id              TEXT PRIMARY KEY,
            invoice_id      TEXT NOT NULL REFERENCES billing_invoices (id) ON DELETE CASCADE,
            tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
            -- Paystack charge reference (same value as the invoice id for
            -- platform-generated checkouts, recorded for join to Paystack's
            -- own settlement reports).
            reference       TEXT NOT NULL,
            -- Amount Paystack reports as charged, in kobo.
            amount_kobo     BIGINT NOT NULL CHECK (amount_kobo >= 0),
            currency        CHAR(3) NOT NULL DEFAULT 'NGN',
            channel         TEXT,
            -- True when amount_kobo >= the invoice total at receipt time.
            amount_covers_invoice BOOLEAN NOT NULL,
            -- Raw event.data object for audit; never parsed again at read
            -- time, so nothing here depends on Paystack's payload shape
            -- staying stable.
            raw_event       JSONB NOT NULL DEFAULT '{}'::jsonb,
            received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (invoice_id, reference)
        );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS billing_settlements_invoice_idx
    ON billing_settlements (invoice_id);
CREATE INDEX IF NOT EXISTS billing_settlements_tenant_idx
    ON billing_settlements (tenant_id, received_at);
CREATE INDEX IF NOT EXISTS billing_settlements_mismatch_idx
    ON billing_settlements (amount_covers_invoice) WHERE NOT amount_covers_invoice;
