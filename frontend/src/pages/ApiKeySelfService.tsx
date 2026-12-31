/**
 * API-Key Self-Service — Round 33, W2.
 *
 * Aligned to the billing-service's real routes
 * (services/python/billing-service/app/main.py):
 *   POST /v1/billing/api-keys                  — issue a key
 *   GET  /v1/billing/api-keys?tenant_id=…      — list keys
 *   POST /v1/billing/api-keys/{key_id}/rotate  — rotate
 *   POST /v1/billing/api-keys/{key_id}/revoke  — revoke
 *
 * The full secret is only returned ONCE at issuance/rotation; the page
 * shows it in a copy-once block and never persists it.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  KeyRound,
  Plus,
  RefreshCw,
  Ban,
  Copy,
  AlertCircle,
} from 'lucide-react';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
const BILLING_BASE = `${API_BASE_URL}/v1/billing`;

async function fetchApi<T>(path: string, init?: RequestInit): Promise<T> {
  const token = localStorage.getItem('auth_token');
  const response = await fetch(`${BILLING_BASE}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers || {}),
    },
    credentials: 'same-origin',
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) {
    let detail = '';
    try {
      const body = await response.json();
      detail = body?.detail ? `: ${typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)}` : '';
    } catch {
      // keep status-only message
    }
    throw new Error(`Billing API failed with status ${response.status}${detail}.`);
  }
  return response.json() as Promise<T>;
}

interface ApiKeyView {
  key_id: string;
  label?: string;
  prefix?: string;
  created_at?: string;
  revoked_at?: string | null;
  [key: string]: unknown;
}

interface ApiKeyIssued extends ApiKeyView {
  secret?: string;
  api_key?: string;
}

export default function ApiKeySelfService() {
  const [tenantId, setTenantId] = useState(localStorage.getItem('tenant_id') || '');
  const [label, setLabel] = useState('');
  const [keys, setKeys] = useState<ApiKeyView[]>([]);
  const [freshSecret, setFreshSecret] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const load = useCallback(async () => {
    if (!tenantId) return;
    setLoading(true);
    setError(null);
    try {
      setKeys(await fetchApi<ApiKeyView[]>(`/api-keys?tenant_id=${encodeURIComponent(tenantId)}`));
      localStorage.setItem('tenant_id', tenantId);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load API keys.');
    } finally {
      setLoading(false);
    }
  }, [tenantId]);

  useEffect(() => {
    if (tenantId) void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const issue = async () => {
    setError(null);
    setFreshSecret(null);
    try {
      const issued = await fetchApi<ApiKeyIssued>('/api-keys', {
        method: 'POST',
        body: JSON.stringify({ tenant_id: tenantId, label: label || undefined }),
      });
      const secret = issued.secret ?? issued.api_key;
      if (secret) setFreshSecret(secret);
      setLabel('');
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Key issuance failed.');
    }
  };

  const act = async (keyId: string, action: 'rotate' | 'revoke') => {
    setError(null);
    setFreshSecret(null);
    try {
      const res = await fetchApi<ApiKeyIssued | ApiKeyView>(`/api-keys/${encodeURIComponent(keyId)}/${action}`, { method: 'POST' });
      if (action === 'rotate') {
        const secret = (res as ApiKeyIssued).secret ?? (res as ApiKeyIssued).api_key;
        if (secret) setFreshSecret(secret);
      }
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : `${action} failed.`);
    }
  };

  const copySecret = async () => {
    if (!freshSecret) return;
    try {
      await navigator.clipboard.writeText(freshSecret);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // clipboard unavailable — the user can still select the text
    }
  };

  return (
    <div className="space-y-6 p-6">
      <header className="flex items-center gap-3">
        <KeyRound className="h-6 w-6 text-primary" />
        <div>
          <h1 className="text-xl font-semibold">API Keys</h1>
          <p className="text-sm text-muted-foreground">
            Issue, rotate, and revoke integration keys. A full secret is shown once — store it in your secrets manager.
          </p>
        </div>
      </header>

      <Card>
        <CardHeader>
          <CardTitle>Tenant</CardTitle>
          <CardDescription>Keys are scoped to a tenant. Enter your tenant ID to manage its keys.</CardDescription>
        </CardHeader>
        <CardContent className="flex gap-2">
          <Input value={tenantId} onChange={(e) => setTenantId(e.target.value)} placeholder="tenant id" className="max-w-sm" />
          <Button variant="outline" onClick={() => void load()} disabled={!tenantId || loading}>
            <RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Load keys
          </Button>
        </CardContent>
      </Card>

      {freshSecret && (
        <Card className="border-primary">
          <CardHeader>
            <CardTitle className="text-base">New secret — shown once</CardTitle>
            <CardDescription>Copy it now. It will not be retrievable after you leave this page.</CardDescription>
          </CardHeader>
          <CardContent className="flex items-center gap-2">
            <code className="flex-1 overflow-auto rounded-md bg-muted p-3 text-xs">{freshSecret}</code>
            <Button variant="outline" onClick={() => void copySecret()}>
              <Copy className="mr-2 h-4 w-4" />{copied ? 'Copied' : 'Copy'}
            </Button>
          </CardContent>
        </Card>
      )}

      {error && (
        <Card className="border-destructive">
          <CardContent className="flex items-center gap-2 pt-6 text-sm text-destructive">
            <AlertCircle className="h-4 w-4" />{error}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Issue a key</CardTitle>
        </CardHeader>
        <CardContent className="flex gap-2">
          <Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="label (e.g. production-backend)" className="max-w-sm" />
          <Button onClick={() => void issue()} disabled={!tenantId}>
            <Plus className="mr-2 h-4 w-4" />Issue key
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Active keys</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {keys.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {tenantId ? 'No keys returned for this tenant.' : 'Enter a tenant ID above.'}
            </p>
          ) : (
            keys.map((k) => (
              <div key={k.key_id} className="flex items-center justify-between rounded-md border p-3">
                <div>
                  <p className="text-sm font-medium">{k.label || k.key_id}</p>
                  <p className="text-xs text-muted-foreground">
                    {k.prefix ? `${k.prefix}…` : k.key_id}
                    {k.created_at ? ` · created ${new Date(k.created_at).toLocaleDateString()}` : ''}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {k.revoked_at ? (
                    <Badge variant="destructive">revoked</Badge>
                  ) : (
                    <>
                      <Badge>active</Badge>
                      <Button variant="outline" size="sm" onClick={() => void act(k.key_id, 'rotate')}>Rotate</Button>
                      <Button variant="default" size="sm" className="bg-red-600 hover:bg-red-700" onClick={() => void act(k.key_id, 'revoke')}>
                        <Ban className="mr-1 h-3 w-3" />Revoke
                      </Button>
                    </>
                  )}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
