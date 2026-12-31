/**
 * Webhook Configuration — Round 33, W2.
 *
 * Aligned to the webhook-service's real routes
 * (services/python/webhook-service/app/main.py):
 *   POST /v1/webhooks                              — register an endpoint
 *   GET  /v1/webhooks                              — list endpoints
 *   GET  /v1/webhooks/{endpoint_id}                — endpoint detail
 *   GET  /v1/webhooks/{endpoint_id}/deliveries     — delivery history
 *
 * Delivery history is shown per endpoint so operators can see failed
 * deliveries without leaving the console.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Webhook,
  Plus,
  RefreshCw,
  AlertCircle,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
const WEBHOOK_BASE = `${API_BASE_URL}/v1/webhooks`;

async function fetchApi<T>(path: string, init?: RequestInit): Promise<T> {
  const token = localStorage.getItem('auth_token');
  const response = await fetch(`${WEBHOOK_BASE}${path}`, {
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
    throw new Error(`Webhook API failed with status ${response.status}${detail}.`);
  }
  return response.json() as Promise<T>;
}

interface WebhookEndpoint {
  endpoint_id?: string;
  id?: string;
  url: string;
  events?: string[];
  active?: boolean;
  [key: string]: unknown;
}

interface Delivery {
  delivery_id?: string;
  status?: string;
  attempts?: number;
  delivered_at?: string;
  [key: string]: unknown;
}

const endpointId = (w: WebhookEndpoint) => String(w.endpoint_id ?? w.id ?? '');

export default function WebhookConfig() {
  const [endpoints, setEndpoints] = useState<WebhookEndpoint[]>([]);
  const [url, setUrl] = useState('');
  const [events, setEvents] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [deliveries, setDeliveries] = useState<Record<string, Delivery[]>>({});

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchApi<WebhookEndpoint[] | { items: WebhookEndpoint[] }>('');
      setEndpoints(Array.isArray(res) ? res : res.items ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load webhooks.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const register = async () => {
    setError(null);
    try {
      await fetchApi<WebhookEndpoint>('', {
        method: 'POST',
        body: JSON.stringify({
          url,
          events: events ? events.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
        }),
      });
      setUrl('');
      setEvents('');
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Registration failed.');
    }
  };

  const toggleDeliveries = async (id: string) => {
    if (expandedId === id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(id);
    if (!deliveries[id]) {
      try {
        const res = await fetchApi<Delivery[] | { items: Delivery[] }>(`/${encodeURIComponent(id)}/deliveries`);
        setDeliveries((prev) => ({ ...prev, [id]: Array.isArray(res) ? res : res.items ?? [] }));
      } catch (e) {
        setDeliveries((prev) => ({
          ...prev,
          [id]: [{ status: 'error', delivery_id: e instanceof Error ? e.message : 'load failed' }],
        }));
      }
    }
  };

  return (
    <div className="space-y-6 p-6">
      <header className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Webhook className="h-6 w-6 text-primary" />
          <div>
            <h1 className="text-xl font-semibold">Webhooks</h1>
            <p className="text-sm text-muted-foreground">
              Register endpoints for platform events and inspect delivery history.
            </p>
          </div>
        </div>
        <Button variant="outline" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Refresh
        </Button>
      </header>

      {error && (
        <Card className="border-destructive">
          <CardContent className="flex items-center gap-2 pt-6 text-sm text-destructive">
            <AlertCircle className="h-4 w-4" />{error}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Register an endpoint</CardTitle>
          <CardDescription>Events is a comma-separated list; leave blank to subscribe to all.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://your-app.example/hooks/fraudfusion" />
          <div className="flex gap-2">
            <Input value={events} onChange={(e) => setEvents(e.target.value)} placeholder="verification.completed, fraud.alert.raised" className="max-w-md" />
            <Button onClick={() => void register()} disabled={!url}>
              <Plus className="mr-2 h-4 w-4" />Register
            </Button>
          </div>
        </CardContent>
      </Card>

      <div className="space-y-3">
        {endpoints.length === 0 && !loading && (
          <Card>
            <CardContent className="pt-6 text-sm text-muted-foreground">No endpoints registered.</CardContent>
          </Card>
        )}
        {endpoints.map((w) => {
          const id = endpointId(w);
          const isOpen = expandedId === id;
          return (
            <Card key={id || w.url}>
              <CardHeader className="flex flex-row items-center justify-between space-y-0">
                <div>
                  <CardTitle className="text-base">{w.url}</CardTitle>
                  <CardDescription>
                    {id}{w.events?.length ? ` · ${w.events.join(', ')}` : ' · all events'}
                  </CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant={w.active === false ? 'secondary' : 'default'}>
                    {w.active === false ? 'inactive' : 'active'}
                  </Badge>
                  <Button variant="secondary" size="sm" onClick={() => void toggleDeliveries(id)} disabled={!id}>
                    {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                    Deliveries
                  </Button>
                </div>
              </CardHeader>
              {isOpen && (
                <CardContent>
                  {(deliveries[id] ?? []).length === 0 ? (
                    <p className="text-sm text-muted-foreground">Loading deliveries…</p>
                  ) : (
                    <ul className="space-y-1 text-sm">
                      {deliveries[id].map((d, i) => (
                        <li key={d.delivery_id ?? i} className="flex items-center gap-2">
                          <Badge variant={d.status === 'delivered' ? 'default' : 'secondary'}>
                            {d.status ?? 'unknown'}
                          </Badge>
                          <span className="text-xs text-muted-foreground">
                            {d.attempts != null ? `${d.attempts} attempt(s)` : ''}
                            {d.delivered_at ? ` · ${new Date(d.delivered_at).toLocaleString()}` : ''}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </CardContent>
              )}
            </Card>
          );
        })}
      </div>
    </div>
  );
}
