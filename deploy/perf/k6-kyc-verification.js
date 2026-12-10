// Round 33, W14: k6 load test for the KYC verification path.
//
//   k6 run -e BASE_URL=https://staging.fraudfusion.example \
//          -e AUTH_TOKEN=<jwt> deploy/perf/k6-kyc-verification.js
//
// KYC is the highest-volume path (every onboarding funnels through it) and
// fans out to BVN/NIN adapters — this test exists to catch adapter
// degradation under load before customers do.
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  scenarios: {
    onboarding_rush: {
      executor: 'ramping-vus',
      startVUs: 1,
      stages: [
        { duration: '1m', target: 20 },
        { duration: '4m', target: 60 },   // sustained: campaign launch
        { duration: '1m', target: 0 },
      ],
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.005'],
    'http_req_duration{endpoint:kyc_submit}': ['p(95)<3000'],
  },
};

const BASE = __ENV.BASE_URL || 'http://localhost:8080';
const TOKEN = __ENV.AUTH_TOKEN || '';

export default function () {
  const payload = JSON.stringify({
    id_type: 'nin',
    // Clearly-fake load-test identity; the adapter layer must return its
    // honest mismatch/unavailable, never a fabricated match.
    id_value: `900${String(__VU).padStart(4, '0')}${String(__ITER % 10000).padStart(4, '0')}`,
    full_name: `Load Tester ${__VU}`,
  });

  const res = http.post(`${BASE}/api/v1/kyc/verify`, payload, {
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(TOKEN ? { Authorization: `Bearer ${TOKEN}` } : {}),
    },
    tags: { endpoint: 'kyc_submit' },
  });
  check(res, {
    'kyc submission handled': (r) => [200, 202, 422].includes(r.status),
    'no 5xx under load': (r) => r.status < 500,
  });

  sleep(0.5);
}
