// Round 33, W14: k6 load test for the land title-check path.
//
//   k6 run -e BASE_URL=https://staging.fraudfusion.example \
//          -e AUTH_TOKEN=<jwt> deploy/perf/k6-land-verify.js
//
// Models the real buyer journey: run a due-diligence pack, then poll the
// status endpoint. Thresholds encode the W13 SLOs — the test FAILS the
// build when p95 latency exceeds 8s or errors exceed 0.5%.
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  scenarios: {
    steady_load: {
      executor: 'ramping-vus',
      startVUs: 1,
      stages: [
        { duration: '1m', target: 10 },   // warm-up
        { duration: '3m', target: 25 },   // business-hours plateau
        { duration: '1m', target: 50 },   // burst: month-end deal rush
        { duration: '1m', target: 0 },    // drain
      ],
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.005'],                 // 99.5% availability SLO
    'http_req_duration{endpoint:verify}': ['p(95)<8000'],  // latency SLO
    'http_req_duration{endpoint:status}': ['p(95)<1000'],
  },
};

const BASE = __ENV.BASE_URL || 'http://localhost:8080';
const TOKEN = __ENV.AUTH_TOKEN || '';

function headers() {
  return {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    ...(TOKEN ? { Authorization: `Bearer ${TOKEN}` } : {}),
  };
}

const STATES = ['lagos', 'fct', 'ogun', 'oyo', 'rivers', 'enugu', 'kaduna'];

export default function () {
  const state = STATES[Math.floor(Math.random() * STATES.length)];
  const payload = JSON.stringify({
    state,
    survey_plan_number: `LOAD/${state.toUpperCase()}/${__VU}-${__ITER}`,
    seller_name: 'Load Test Seller',
    asking_price_ngn: 45000000,
  });

  const verify = http.post(`${BASE}/api/v1/verify`, payload, {
    headers: headers(),
    tags: { endpoint: 'verify' },
  });
  check(verify, {
    'verify accepted': (r) => r.status === 200 || r.status === 202,
  });

  const id = verify.json('verification_id') || verify.json('id');
  if (id) {
    const status = http.get(`${BASE}/api/v1/status/${id}`, {
      headers: headers(),
      tags: { endpoint: 'status' },
    });
    check(status, {
      'status retrievable': (r) => r.status === 200,
    });
  }

  sleep(1);
}
