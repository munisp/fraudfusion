/**
 * Report Center — Round 33, W2.
 *
 * Aligned to the land-verification-service's real report route:
 *   GET /api/v1/report/{verification_id}
 *
 * Fetches the full due-diligence report for a completed verification and
 * renders it for print/export. The report body is whatever the service
 * returns — nothing is synthesized client-side.
 */

import React, { useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  FileText,
  Download,
  Printer,
  AlertCircle,
} from 'lucide-react';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

export default function ReportCenter() {
  const [verificationId, setVerificationId] = useState('');
  const [report, setReport] = useState<unknown>(null);
  const [contentType, setContentType] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    if (!verificationId) return;
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const token = localStorage.getItem('auth_token');
      const response = await fetch(
        `${API_BASE_URL}/api/v1/report/${encodeURIComponent(verificationId)}`,
        {
          headers: {
            Accept: 'application/json',
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          credentials: 'same-origin',
          signal: AbortSignal.timeout(30_000),
        },
      );
      if (!response.ok) {
        throw new Error(`Report request failed with status ${response.status}.`);
      }
      setContentType(response.headers.get('content-type'));
      setReport(await response.json());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load report.');
    } finally {
      setLoading(false);
    }
  };

  const download = () => {
    if (report == null) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `fraudfusion-report-${verificationId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6 p-6">
      <header className="flex items-center gap-3">
        <FileText className="h-6 w-6 text-primary" />
        <div>
          <h1 className="text-xl font-semibold">Report Center</h1>
          <p className="text-sm text-muted-foreground">
            Pull the full due-diligence report for any verification ID — the evidence pack a bank or
            lawyer can review.
          </p>
        </div>
      </header>

      <Card>
        <CardHeader>
          <CardTitle>Fetch a report</CardTitle>
          <CardDescription>Verification IDs are recorded in Case Management when you run a title check.</CardDescription>
        </CardHeader>
        <CardContent className="flex gap-2">
          <Input
            value={verificationId}
            onChange={(e) => setVerificationId(e.target.value)}
            placeholder="verification id"
            className="max-w-md"
          />
          <Button onClick={() => void load()} disabled={!verificationId || loading}>
            {loading ? 'Loading…' : 'Load report'}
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

      {report != null && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle className="text-base">Report {verificationId}</CardTitle>
              <CardDescription>{contentType ?? 'application/json'}</CardDescription>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={download}>
                <Download className="mr-2 h-4 w-4" />Download JSON
              </Button>
              <Button variant="outline" size="sm" onClick={() => window.print()}>
                <Printer className="mr-2 h-4 w-4" />Print
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            <pre className="max-h-[32rem] overflow-auto rounded-md bg-muted p-4 text-xs print:max-h-none">
              {JSON.stringify(report, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
