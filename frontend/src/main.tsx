import React, { Suspense, lazy, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

// Route-level code splitting: each console (and its icon set) is loaded on demand.
const JourneyDashboard = lazy(() => import('./pages/JourneyDashboard'));
const FraudSignalsConsole = lazy(() => import('./pages/FraudSignalsConsole'));

type View = 'journeys' | 'signals';

function App() {
  const [view, setView] = useState<View>('journeys');
  return (
    <div>
      <nav className="flex gap-2 border-b px-6 py-3" aria-label="Consoles">
        <button
          type="button"
          onClick={() => setView('journeys')}
          aria-pressed={view === 'journeys'}
          className={`rounded-md px-3 py-1.5 text-sm font-medium ${
            view === 'journeys' ? 'bg-primary text-primary-foreground' : 'text-muted-foreground'
          }`}
        >
          Journeys
        </button>
        <button
          type="button"
          onClick={() => setView('signals')}
          aria-pressed={view === 'signals'}
          className={`rounded-md px-3 py-1.5 text-sm font-medium ${
            view === 'signals' ? 'bg-primary text-primary-foreground' : 'text-muted-foreground'
          }`}
        >
          Fraud Signals
        </button>
      </nav>
      {view === 'journeys' ? <JourneyDashboard /> : <FraudSignalsConsole />}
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
