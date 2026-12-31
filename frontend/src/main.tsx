import React, { Suspense, lazy, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

// Route-level code splitting: each console (and its icon set) is loaded on demand.
const JourneyDashboard = lazy(() => import('./pages/JourneyDashboard'));
const FraudSignalsConsole = lazy(() => import('./pages/FraudSignalsConsole'));
const LandTitleCheckConsole = lazy(() => import('./pages/LandTitleCheckConsole'));
const CaseManagement = lazy(() => import('./pages/CaseManagement'));
const ApiKeySelfService = lazy(() => import('./pages/ApiKeySelfService'));
const WebhookConfig = lazy(() => import('./pages/WebhookConfig'));
const ReportCenter = lazy(() => import('./pages/ReportCenter'));

type View = 'journeys' | 'signals' | 'land' | 'cases' | 'apikeys' | 'webhooks' | 'reports';

const VIEWS: Array<{ key: View; label: string }> = [
  { key: 'journeys', label: 'Journeys' },
  { key: 'signals', label: 'Fraud Signals' },
  { key: 'land', label: 'Land Title Check' },
  { key: 'cases', label: 'Cases' },
  { key: 'apikeys', label: 'API Keys' },
  { key: 'webhooks', label: 'Webhooks' },
  { key: 'reports', label: 'Reports' },
];

function App() {
  const [view, setView] = useState<View>('journeys');
  return (
    <div>
      <nav className="flex flex-wrap gap-2 border-b px-6 py-3" aria-label="Consoles">
        {VIEWS.map(({ key, label }) => (
          <button
            key={key}
            type="button"
            onClick={() => setView(key)}
            aria-pressed={view === key}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${
              view === key ? 'bg-primary text-primary-foreground' : 'text-muted-foreground'
            }`}
          >
            {label}
          </button>
        ))}
      </nav>
      {view === 'journeys' && <JourneyDashboard />}
      {view === 'signals' && <FraudSignalsConsole />}
      {view === 'land' && <LandTitleCheckConsole />}
      {view === 'cases' && <CaseManagement />}
      {view === 'apikeys' && <ApiKeySelfService />}
      {view === 'webhooks' && <WebhookConfig />}
      {view === 'reports' && <ReportCenter />}
    </div>
  );
}

const rootElement = document.getElementById('root');
if (!rootElement) {
  throw new Error('The application root element is missing.');
}

createRoot(rootElement).render(
  <React.StrictMode>
    <Suspense fallback={<div role="status" aria-live="polite">Loading dashboard…</div>}>
      <App />
    </Suspense>
  </React.StrictMode>,
);
