/**
 * Case Management — Round 33, W2.
 *
 * Tracks land verifications this partner initiated (recorded by the
 * Land Title-Check Console) against the service's real status route:
 *   GET /api/v1/status/{verification_id}
 *
 * The service has no partner-facing list endpoint today, so the page is
 * honest about its scope: it tracks cases YOU submitted from this browser.
 * It never fabricates case state — a status the service does not return
 * is shown as "unknown".
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  FolderOpen,
  RefreshCw,
  Trash2,
  AlertCircle,
} from 'lucide-react';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
const CASES_KEY = 'land_verification_cases';

interface TrackedCase {
  id: string;
  summary: string;
  at: string;
}

interface CaseStatus {
  id: string;
  status: string;
  detail?: unknown;
  error?: string;
}

async function fetchStatus(id: string): Promise<CaseStatus> {
  const token = localStorage.getItem('auth_token');
  try {
    const response = await fetch(`${API_BASE_URL}/api/v1/status/${encodeURIComponent(id)}`, {
      headers: {
        Accept: 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      credentials: 'same-origin',
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) {
      return { id, status: 'unknown', error: `status ${response.status}` };
    }
    const body = await response.json();
    return { id, status: String(body.status ?? 'unknown'), detail: body };
  } catch (e) {
    return { id, status: 'unreachable', error: e instanceof Error ? e.message : 'request failed' };
  }
}

function loadCases(): TrackedCase[] {
  try {
    const raw = localStorage.getItem(CASES_KEY);
    return raw ? (JSON.parse(raw) as TrackedCase[]) : [];
  } catch {
    return [];
  }
}

export default function CaseManagement() {
  const [cases, setCases] = useState<TrackedCase[]>(loadCases);
  const [statuses, setStatuses] = useState<Record<string, CaseStatus>>({});
  const [refreshing, setRefreshing] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    const entries = await Promise.all(cases.map((c) => fetchStatus(c.id)));
    const map: Record<string, CaseStatus> = {};
    for (const s of entries) map[s.id] = s;
    setStatuses(map);
    setRefreshing(false);
  }, [cases]);

  useEffect(() => {
    if (cases.length > 0) void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const removeCase = (id: string) => {
    const next = cases.filter((c) => c.id !== id);
    setCases(next);
    localStorage.setItem(CASES_KEY, JSON.stringify(next));
    setStatuses((prev) => {
      const copy = { ...prev };
      delete copy[id];
      return copy;
    });
  };

  return (
    <div className="space-y-6 p-6">
      <header className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <FolderOpen className="h-6 w-6 text-primary" />
          <div>
            <h1 className="text-xl font-semibold">Case Management</h1>
            <p className="text-sm text-muted-foreground">
              Verifications you initiated from this browser, polled live against the service.
            </p>
          </div>
        </div>
        <Button variant="outline" onClick={() => void refresh()} disabled={refreshing || cases.length === 0}>
          <RefreshCw className={`mr-2 h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />Refresh
        </Button>
      </header>

      {cases.length === 0 ? (
        <Card>
          <CardContent className="pt-6 text-sm text-muted-foreground">
            No cases yet. Run a title check from the Land Title-Check console and it will appear here.
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-3">
          {cases.map((c) => {
            const s = statuses[c.id];
            return (
              <Card key={c.id}>
                <CardHeader className="flex flex-row items-center justify-between space-y-0">
                  <div>
                    <CardTitle className="text-base">{c.summary}</CardTitle>
                    <CardDescription>
                      {c.id} · submitted {new Date(c.at).toLocaleString()}
                    </CardDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    {s ? (
                      <Badge variant={s.error ? 'secondary' : 'default'}>
                        {s.status}{s.error ? ` (${s.error})` : ''}
                      </Badge>
                    ) : (
                      <Badge variant="secondary">loading…</Badge>
                    )}
                    <Button variant="secondary" size="sm" onClick={() => setExpanded(expanded === c.id ? null : c.id)}>
                      {expanded === c.id ? 'Hide' : 'Detail'}
                    </Button>
                    <Button variant="secondary" size="sm" onClick={() => removeCase(c.id)} aria-label={`Remove case ${c.id}`}>
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </CardHeader>
                {expanded === c.id && s?.detail != null && (
                  <CardContent>
                    <pre className="max-h-64 overflow-auto rounded-md bg-muted p-4 text-xs">
                      {JSON.stringify(s.detail, null, 2)}
                    </pre>
                  </CardContent>
                )}
                {expanded === c.id && s?.error && (
                  <CardContent className="flex items-center gap-2 text-sm text-destructive">
                    <AlertCircle className="h-4 w-4" />{s.error}
                  </CardContent>
                )}
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
