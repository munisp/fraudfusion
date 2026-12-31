/**
 * Fraud Signals Console
 *
 * Aligned to the fraud-signals service's real routes
 * (services/python/fraud-signals/main.py):
 *   GET  /health                                — live detector registry
 *   POST /api/v1/signals/shadow/{detector}      — shadow evaluation (default;
 *                                                 never writes enforcement
 *                                                 history)
 *   POST /api/v1/signals/{detector}             — enforce evaluation (writes
 *                                                 the event + audit row)
 *   GET  /api/v1/signals/scores/{detector}      — score distribution for
 *                                                 threshold tuning
 *   GET  /api/v1/signals/chain/{detector}       — tamper-evident audit-chain
 *                                                 verification
 *
 * The detector list is sourced live from /health — nothing is hardcoded, so
 * new detectors appear the moment the service registers them. Evaluations
 * default to SHADOW mode: the console is safe to experiment with and never
 * pollutes enforcement history unless the operator explicitly selects
 * enforce mode. Anything the API does not return is not shown.
 */

import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Input } from "@/components/ui/input";
import {
  ShieldCheck,
  ShieldAlert,
  ShieldQuestion,
  Play,
  RefreshCw,
  Link2,
  BarChart3,
  AlertCircle,
} from 'lucide-react';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

async function fetchApi<T>(path: string, init?: RequestInit, signal?: AbortSignal): Promise<T> {
  const token = localStorage.getItem('auth_token');
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers || {}),
    },
    credentials: 'same-origin',
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000),
  });
  if (!response.ok) {
    let detail = '';
    try {
      const body = await response.json();
      detail = body?.detail ? `: ${typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)}` : '';
    } catch {
      // Non-JSON error body; keep the status-only message.
    }
    throw new Error(`Fraud-signals API request failed with status ${response.status}${detail}.`);
  }
  return response.json() as Promise<T>;
}

// --- Contract types (mirror services/python/fraud-signals/main.py) ---------

interface HealthResponse {
  status: string;
  store: string;
  geo: string;
  detectors: string[];
  mesh: boolean | string;
  metering: unknown;
}

interface Factor {
  code: string;
  detail: string;
  weight: number;
}

interface EvalResponse {
  detector: string;
  subject_id: string;
  score: number;
  verdict: 'block' | 'review' | 'clear' | string;
  factors: Factor[];
  mode: 'shadow' | 'enforce' | string;
  audit_hash: string | null;
  audit: string;
}

interface ScoreDistribution {
  detector: string;
  mode: string;
  count: number;
  min: number | null;
  max: number | null;
  mean: number | null;
  rows: { subject_id: string; score: number; verdict: string; created_at: string }[];
}

interface ChainVerification {
  detector: string;
  valid?: boolean;
  broken_at?: string;
  entries?: number;
}

function verdictBadge(verdict: string) {
  if (verdict === 'block') {
    return <Badge variant="destructive" className="gap-1"><ShieldAlert className="h-3 w-3" />block</Badge>;
  }
  if (verdict === 'review') {
    return <Badge variant="secondary" className="gap-1"><ShieldQuestion className="h-3 w-3" />review</Badge>;
  }
  if (verdict === 'clear') {
    return <Badge variant="default" className="gap-1"><ShieldCheck className="h-3 w-3" />clear</Badge>;
  }
  return <Badge variant="outline">{verdict}</Badge>;
}

export default function FraudSignalsConsole() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);

  const [subjectId, setSubjectId] = useState('console-subject');
  const [payloadText, setPayloadText] = useState('{}');
  const [eventsText, setEventsText] = useState('');
  const [historyDays, setHistoryDays] = useState('90');
  const [mode, setMode] = useState<'shadow' | 'enforce'>('shadow');

  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState<EvalResponse | null>(null);
  const [evalError, setEvalError] = useState<string | null>(null);

  const [scores, setScores] = useState<ScoreDistribution | null>(null);
  const [scoresError, setScoresError] = useState<string | null>(null);
  const [chain, setChain] = useState<ChainVerification | null>(null);
  const [chainError, setChainError] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const loadHealth = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setHealthError(null);
    try {
      const h = await fetchApi<HealthResponse>('/health', undefined, controller.signal);
      setHealth(h);
      setSelected((prev) => (prev && h.detectors.includes(prev) ? prev : h.detectors[0] ?? null));
    } catch (err) {
      if (!controller.signal.aborted) {
        setHealth(null);
        setHealthError(err instanceof Error ? err.message : String(err));
      }
    }
  }, []);

  useEffect(() => {
    loadHealth();
    return () => abortRef.current?.abort();
  }, [loadHealth]);

  const loadScores = useCallback(async (detector: string) => {
    setScoresError(null);
    try {
      setScores(await fetchApi<ScoreDistribution>(
        `/api/v1/signals/scores/${encodeURIComponent(detector)}?mode=shadow`));
    } catch (err) {
      setScores(null);
      setScoresError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const loadChain = useCallback(async (detector: string) => {
    setChainError(null);
    try {
      setChain(await fetchApi<ChainVerification>(
        `/api/v1/signals/chain/${encodeURIComponent(detector)}`));
    } catch (err) {
      setChain(null);
      setChainError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    if (selected) {
      loadScores(selected);
      loadChain(selected);
      setEvalResult(null);
      setEvalError(null);
    }
  }, [selected, loadScores, loadChain]);

  const runEvaluation = async () => {
    if (!selected) return;
    setEvaluating(true);
    setEvalError(null);
    setEvalResult(null);
    try {
      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(payloadText || '{}');
      } catch {
        throw new Error('Payload is not valid JSON.');
      }
      let events: unknown[] | undefined;
      if (eventsText.trim()) {
        try {
          const parsed = JSON.parse(eventsText);
          if (!Array.isArray(parsed)) throw new Error('not an array');
          events = parsed;
        } catch {
          throw new Error('Events must be a JSON array of {payload, created_at} objects.');
        }
      }
      const days = Number.parseInt(historyDays, 10);
      const path = mode === 'shadow'
        ? `/api/v1/signals/shadow/${encodeURIComponent(selected)}`
        : `/api/v1/signals/${encodeURIComponent(selected)}`;
      const result = await fetchApi<EvalResponse>(path, {
        method: 'POST',
        body: JSON.stringify({
          subject_id: subjectId,
          payload,
          events,
          history_days: Number.isFinite(days) ? days : 90,
          record_event: mode === 'enforce',
        }),
      });
      setEvalResult(result);
      if (selected) loadScores(selected);
    } catch (err) {
      setEvalError(err instanceof Error ? err.message : String(err));
    } finally {
      setEvaluating(false);
    }
  };

  if (healthError) {
    return (
      <div className="p-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <AlertCircle className="h-5 w-5" /> Fraud-signals service unreachable
            </CardTitle>
            <CardDescription>{healthError}</CardDescription>
          </CardHeader>
          <CardContent>
            <Button onClick={loadHealth} variant="outline" className="gap-2">
              <RefreshCw className="h-4 w-4" /> Retry
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (!health) {
    return <div role="status" aria-live="polite" className="p-6">Loading detector registry…</div>;
  }

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Fraud Signals Console</h1>
          <p className="text-sm text-muted-foreground">
            {health.detectors.length} detectors registered · store {health.store} · geo {health.geo}
          </p>
        </div>
        <Button onClick={loadHealth} variant="outline" size="sm" className="gap-2">
          <RefreshCw className="h-4 w-4" /> Refresh
        </Button>
      </div>

      <Tabs defaultValue={health.detectors[0] ?? ''} value={selected ?? undefined} onValueChange={setSelected}>
        <TabsList className="flex flex-wrap h-auto">
          {health.detectors.map((d) => (
            <TabsTrigger key={d} value={d}>{d}</TabsTrigger>
          ))}
        </TabsList>

        {selected && (
          <TabsContent value={selected} className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Evaluate — {selected}</CardTitle>
                <CardDescription>
                  {mode === 'shadow'
                    ? 'Shadow mode: full scoring + tamper-evident audit row, but no enforcement history is written.'
                    : 'Enforce mode: the event is recorded and scored on the enforcement path.'}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <label className="space-y-1">
                    <span className="text-sm font-medium">Subject ID</span>
                    <Input value={subjectId} onChange={(e) => setSubjectId(e.target.value)} />
                  </label>
                  <label className="space-y-1">
                    <span className="text-sm font-medium">History window (days)</span>
                    <Input value={historyDays} onChange={(e) => setHistoryDays(e.target.value)} />
                  </label>
                  <label className="space-y-1">
                    <span className="text-sm font-medium">Mode</span>
                    <select
                      className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
                      value={mode}
                      onChange={(e) => setMode(e.target.value as 'shadow' | 'enforce')}
                    >
                      <option value="shadow">shadow (safe)</option>
                      <option value="enforce">enforce (writes history)</option>
                    </select>
                  </label>
                </div>
                <label className="space-y-1 block">
                  <span className="text-sm font-medium">Payload (JSON object)</span>
                  <textarea
                    className="flex min-h-[120px] w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-sm"
                    value={payloadText}
                    onChange={(e) => setPayloadText(e.target.value)}
                    spellCheck={false}
                  />
                </label>
                <label className="space-y-1 block">
                  <span className="text-sm font-medium">
                    Inline history events (optional JSON array of {'{payload, created_at}'})
                  </span>
                  <textarea
                    className="flex min-h-[80px] w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-sm"
                    value={eventsText}
                    onChange={(e) => setEventsText(e.target.value)}
                    spellCheck={false}
                  />
                </label>
                <Button onClick={runEvaluation} disabled={evaluating || !subjectId.trim()} className="gap-2">
                  <Play className="h-4 w-4" /> {evaluating ? 'Evaluating…' : 'Run evaluation'}
                </Button>

                {evalError && (
                  <p role="alert" className="text-sm text-destructive">{evalError}</p>
                )}

                {evalResult && (
                  <div className="rounded-md border p-4 space-y-3">
                    <div className="flex items-center gap-3">
                      <span className="text-3xl font-bold">{evalResult.score.toFixed(3)}</span>
                      {verdictBadge(evalResult.verdict)}
                      <Badge variant="outline">{evalResult.mode}</Badge>
                      <Badge variant={evalResult.audit === 'ok' ? 'default' : 'secondary'}>
                        audit: {evalResult.audit}
                      </Badge>
                    </div>
                    {evalResult.factors.length > 0 ? (
                      <table className="w-full text-sm">
                        <thead>
                          <tr className="text-left text-muted-foreground">
                            <th className="py-1">factor</th>
                            <th className="py-1">detail</th>
                            <th className="py-1 text-right">weight</th>
                          </tr>
                        </thead>
                        <tbody>
                          {evalResult.factors.map((f) => (
                            <tr key={f.code} className="border-t">
                              <td className="py-1 font-mono text-xs">{f.code}</td>
                              <td className="py-1">{f.detail}</td>
                              <td className="py-1 text-right font-mono text-xs">{f.weight.toFixed(2)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    ) : (
                      <p className="text-sm text-muted-foreground">No factors fired.</p>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <BarChart3 className="h-5 w-5" /> Shadow score distribution
                  </CardTitle>
                  <CardDescription>
                    Threshold-tuning view — shadow evals only, never enforcement records.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {scoresError && <p role="alert" className="text-sm text-destructive">{scoresError}</p>}
                  {scores && (
                    scores.count === 0 ? (
                      <p className="text-sm text-muted-foreground">
                        No shadow evaluations recorded for this detector yet.
                      </p>
                    ) : (
                      <dl className="grid grid-cols-2 gap-2 text-sm">
                        <dt className="text-muted-foreground">evaluations</dt><dd>{scores.count}</dd>
                        <dt className="text-muted-foreground">min</dt><dd>{scores.min?.toFixed(3)}</dd>
                        <dt className="text-muted-foreground">max</dt><dd>{scores.max?.toFixed(3)}</dd>
                        <dt className="text-muted-foreground">mean</dt><dd>{scores.mean?.toFixed(3)}</dd>
                      </dl>
                    )
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Link2 className="h-5 w-5" /> Audit-chain integrity
                  </CardTitle>
                  <CardDescription>
                    Tamper-evident hash chain over this detector's evaluation rows.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {chainError && <p role="alert" className="text-sm text-destructive">{chainError}</p>}
                  {chain && (
                    chain.valid ? (
                      <p className="text-sm">
                        <Badge variant="default" className="gap-1">
                          <ShieldCheck className="h-3 w-3" /> intact
                        </Badge>{' '}
                        {chain.entries ?? 0} entries verified
                      </p>
                    ) : (
                      <p className="text-sm">
                        <Badge variant="destructive" className="gap-1">
                          <ShieldAlert className="h-3 w-3" /> broken
                        </Badge>{' '}
                        at entry {chain.broken_at}
                      </p>
                    )
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>
        )}
      </Tabs>
    </div>
  );
}
