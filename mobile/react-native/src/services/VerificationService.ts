import axios from 'axios';
import { logger } from './logger';

/**
 * Code verification for the events/commerce trust layer (Round 65).
 *
 * Unlike the KYC APIs these endpoints are PUBLIC (no session required) —
 * a buyer verifying a ticket or a merchant checking a payee code must not
 * need an account. We deliberately do NOT route through the authenticated
 * MobileApi client: verification must work logged-out.
 */

export interface PublicVerdict {
  signature: 'valid' | 'invalid';
  verdict: string;
  detail?: string;
  ticket_state?: string;
}

export interface PayeeInfo {
  verdict: string;
  merchant_name?: string;
  merchant_id?: string;
  stall_ref?: string;
  terminal_label?: string;
  tenant_id?: string;
  detail?: string;
}

function publicBaseUrl(): string {
  const runtime = globalThis as typeof globalThis & {
    __FRAUDFUSION_EVENTS_CONFIG__?: { baseUrl: string };
  };
  const baseUrl = runtime.__FRAUDFUSION_EVENTS_CONFIG__?.baseUrl;
  if (!baseUrl) throw new Error('Events API base URL is required');
  return baseUrl.replace(/\/$/, '');
}

const publicClient = axios.create({ timeout: 8_000 });

export const VerificationService = {
  /** Public ticket/product verdict — works logged-out. */
  async verifyCode(code: string): Promise<PublicVerdict> {
    try {
      const r = await publicClient.get<PublicVerdict>(
        `${publicBaseUrl()}/v1/public/verify`,
        { params: { code } },
      );
      return r.data;
    } catch (error) {
      logger.warn('verifyCode failed', { error: String(error) });
      throw error;
    }
  },

  /** Server-rendered payee identity before any payment (anti QR-swap). */
  async lookupPayee(code: string): Promise<PayeeInfo> {
    try {
      const r = await publicClient.get<PayeeInfo>(
        `${publicBaseUrl()}/v1/public/pay`,
        { params: { code } },
      );
      return r.data;
    } catch (error) {
      logger.warn('lookupPayee failed', { error: String(error) });
      throw error;
    }
  },
};
