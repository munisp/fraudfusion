/**
 * Land Title-Check Console — Round 33, W2.
 *
 * Aligned to the land-verification-service's real routes
 * (services/land-verification-service/api/main.py):
 *   POST /api/v1/verify                    — run the full due-diligence pack
 *   GET  /api/v1/status/{verification_id}  — poll a running verification
 *   GET  /api/v1/integrations/status       — adapter availability (honest
 *                                            unavailable display, never faked)
 *
 * Submitted verification IDs are recorded in localStorage so the Case
 * Management page can track them — the console never invents case state
 * the service does not return.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  MapPin,
  Play,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  AlertCircle,
  Landmark,
} from 'lucide-react';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
const LAND_BASE = `${API_BASE_URL}/api/v1`;
const CASES_KEY = 'land_verification_cases';

async function fetchApi<T>(path: string, init?: RequestInit): Promise<T> {
  const token = localStorage.getItem('auth_token');
  const response = await fetch(`${LAND_BASE}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers || {}),
    },
    credentials: 'same-origin',
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok) {
    let detail = '';
    try {
      const body = await response.json();
      detail = body?.detail ? `: ${typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)}` : '';
    } catch {
      // keep status-only message
    }
    throw new Error(`Land verification API failed with status ${response.status}${detail}.`);
  }
  return response.json() as Promise<T>;
}

interface IntegrationStatus {
  [adapter: string]: { available?: boolean; reason?: string } | string;
}

interface VerifyResponse {
  verification_id?: string;
  id?: string;
  status?: string;
  [key: string]: unknown;
}

const STATES = ['lagos', 'fct', 'ogun', 'oyo', 'rivers', 'enugu', 'kaduna'];

export function recordCase(id: string, summary: string) {
  try {
    const raw = localStorage.getItem(CASES_KEY);
    const cases: Array<{ id: string; summary: string; at: string }> = raw ? JSON.parse(raw) : [];
    if (!cases.some((c) => c.id === id)) {
      cases.unshift({ id, summary, at: new Date().toISOString() });
      localStorage.setItem(CASES_KEY, JSON.stringify(cases.slice(0, 100)));
    }
  } catch {
    // storage unavailable — the verification itself is unaffected
  }
}

export default function LandTitleCheckConsole() {
  const [state, setState] = useState('lagos');
  const [surveyPlanNumber, setSurveyPlanNumber] = useState('');
  const [sellerName, setSellerName] = useState('');
  const [sellerIdType, setSellerIdType] = useState<'nin' | 'bvn'>('nin');
  const [sellerIdValue, setSellerIdValue] = useState('');
  const [developerRc, setDeveloperRc] = useState('');
  const [askingPrice, setAskingPrice] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<VerifyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [integrations, setIntegrations] = useState<IntegrationStatus | null>(null);
  const [intError, setIntError] = useState<string | null>(null);

  const loadIntegrations = useCallback(async () => {
    try {
      setIntError(null);
      setIntegrations(await fetchApi<IntegrationStatus>('/integrations/status'));
    } catch (e) {
      setIntegrations(null);
      setIntError(e instanceof Error ? e.message : 'Integration status unavailable.');
    }
  }, []);

  useEffect(() => {
    void loadIntegrations();
  }, [loadIntegrations]);

  const submit = async () => {
    setSubmitting(true);
    setError(null);
    setResult(null);
    try {
      const payload: Record<string, unknown> = {
        state,
        survey_plan_number: surveyPlanNumber || undefined,
        seller_name: sellerName || undefined,
        seller_id_type: sellerIdType,
        seller_id_value: sellerIdValue || undefined,
        developer_rc_number: developerRc || undefined,
        asking_price_ngn: askingPrice ? Number(askingPrice) : undefined,
      };
      const res = await fetchApi<VerifyResponse>('/verify', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setResult(res);
      const id = res.verification_id ?? res.id;
      if (id) recordCase(id, `${state.toUpperCase()} — ${sellerName || surveyPlanNumber || 'verification'}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Verification request failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const verdictBadge = (verdict: unknown) => {
    const v = String(verdict || '').toLowerCase();
    if (v === 'blocked' || v === 'high_risk') {
      return <Badge variant="destructive"><ShieldAlert className="mr-1 h-3 w-3" />{v}</Badge>;
    }
    if (v === 'proceed' || v === 'clear' || v === 'low_risk') {
      return <Badge><ShieldCheck className="mr-1 h-3 w-3" />{v}</Badge>;
    }
    return <Badge variant="secondary"><ShieldQuestion className="mr-1 h-3 w-3" />{v || 'pending'}</Badge>;
  };

  return (
    <div className="space-y-6 p-6">
      <header className="flex items-center gap-3">
        <Landmark className="h-6 w-6 text-primary" />
        <div>
          <h1 className="text-xl font-semibold">Land Title-Check Console</h1>
          <p className="text-sm text-muted-foreground">
            Full due-diligence pack: search, charting, seller identity (NIN/BVN), developer CAC,
            price benchmark, red flags, and the deal gate. No verified search + charting = no payment.
          </p>
        </div>
      </header>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><MapPin className="h-4 w-4" />Integration availability</CardTitle>
          <CardDescription>Live adapter status from the service — unavailable is shown, never hidden.</CardDescription>
        </CardHeader>
        <CardContent>
          {intError && (
            <p className="flex items-center gap-2 text-sm text-destructive"><AlertCircle className="h-4 w-4" />{intError}</p>
          )}
          {integrations && (
            <div className="flex flex-wrap gap-2">
              {Object.entries(integrations).map(([name, val]) => {
                const available = typeof val === 'object' && val !== null ? Boolean((val as { available?: boolean }).available) : null;
                return (
                  <Badge key={name} variant={available ? 'default' : 'secondary'}>
                    {name}: {available === null ? String(val) : available ? 'available' : 'unavailable'}
                  </Badge>
                );
              })}
            </div>
          )}
          {!integrations && !intError && <p className="text-sm text-muted-foreground">Loading…</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Run a title check</CardTitle>
          <CardDescription>Every field is optional — the service scores what it receives and marks the rest unavailable.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <label className="space-y-1 text-sm">
              <span className="font-medium">State</span>
              <select
                className="w-full rounded-md border bg-background px-3 py-2 text-sm"
                value={state}
                onChange={(e) => setState(e.target.value)}
              >
                {STATES.map((s) => <option key={s} value={s}>{s.toUpperCase()}</option>)}
              </select>
            </label>
            <label className="space-y-1 text-sm">
              <span className="font-medium">Survey plan number</span>
              <Input value={surveyPlanNumber} onChange={(e) => setSurveyPlanNumber(e.target.value)} placeholder="e.g. LS/2026/00123" />
            </label>
            <label className="space-y-1 text-sm">
              <span className="font-medium">Seller full name</span>
              <Input value={sellerName} onChange={(e) => setSellerName(e.target.value)} placeholder="As on the title document" />
            </label>
            <div className="grid grid-cols-3 gap-2">
              <label className="space-y-1 text-sm">
                <span className="font-medium">ID type</span>
                <select
                  className="w-full rounded-md border bg-background px-3 py-2 text-sm"
                  value={sellerIdType}
                  onChange={(e) => setSellerIdType(e.target.value as 'nin' | 'bvn')}
                >
                  <option value="nin">NIN</option>
                  <option value="bvn">BVN</option>
                </select>
              </label>
              <label className="col-span-2 space-y-1 text-sm">
                <span className="font-medium">ID value</span>
                <Input value={sellerIdValue} onChange={(e) => setSellerIdValue(e.target.value)} placeholder="11-digit NIN/BVN" />
              </label>
            </div>
            <label className="space-y-1 text-sm">
              <span className="font-medium">Developer RC number (estate purchases)</span>
              <Input value={developerRc} onChange={(e) => setDeveloperRc(e.target.value)} placeholder="CAC RC number" />
            </label>
            <label className="space-y-1 text-sm">
              <span className="font-medium">Asking price (₦)</span>
              <Input value={askingPrice} onChange={(e) => setAskingPrice(e.target.value)} inputMode="numeric" placeholder="e.g. 45000000" />
            </label>
          </div>
          <Button onClick={() => void submit()} disabled={submitting}>
            <Play className="mr-2 h-4 w-4" />{submitting ? 'Running checks…' : 'Run due diligence'}
          </Button>
        </CardContent>
      </Card>

      {error && (
        <Card className="border-destructive">
          <CardContent className="flex items-center gap-2 pt-6 text-sm text-destructive">
            <AlertCircle className="h-4 w-4" />{error}
          </CardContent>
        </Card>
      )}

      {result && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-3">
              Result {verdictBadge((result as { verdict?: unknown }).verdict ?? result.status)}
            </CardTitle>
            <CardDescription>
              Verification ID: {(result.verification_id ?? result.id) as string}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <pre className="max-h-96 overflow-auto rounded-md bg-muted p-4 text-xs">
              {JSON.stringify(result, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
