// Visitors before and during a flood of requests that cost the rules a lot of time and break none of them.
import http from 'k6/http';
import { Counter } from 'k6/metrics';
import { headers, TREND_STATS, visit } from './visitors.js';
export { handleSummary } from './visitors.js';

const { ATTACKERS, FLOOD_RATE, RATE, SECONDS } = __ENV;
const flood = new Counter('flood_requests');
const visitors = (phase, startTime) => ({
  executor: 'constant-arrival-rate', rate: Number(RATE), duration: `${SECONDS}s`, startTime, preAllocatedVUs: 50, maxVUs: 1000, env: { PHASE: phase },
});
const during = `${Number(SECONDS) + 5}s`;

const thresholds = {};
for (const p of ['before', 'during']) {
  thresholds[`visitor_ms{phase:${p}}`] = ['max>=0'];
  thresholds[`visitor_requests{phase:${p}}`] = ['count>=0'];
  thresholds[`visitor_failed{phase:${p}}`] = ['count>=0'];
}
for (const s of ['0', '200', '403', '413', '429', '503']) thresholds[`flood_requests{status:${s}}`] = ['count>=0'];

export const options = {
  scenarios: {
    before: visitors('before', '3s'),
    during: visitors('during', during),
    flood: {
      executor: 'constant-arrival-rate', rate: Number(FLOOD_RATE), duration: `${Number(SECONDS) + 2}s`, startTime: `${Number(SECONDS) + 3}s`,
      preAllocatedVUs: 200, maxVUs: 1000, gracefulStop: '2s', exec: 'attack',
    },
  },
  thresholds, summaryTrendStats: TREND_STATS,
};

const body = Array.from({ length: 900 }, (_, i) => `feld${i}=${'wert mit etwas text '.repeat(3)}${i}`).join('&').replaceAll(' ', '+');

export default function () {
  visit('http://schild:8080', { phase: __ENV.PHASE });
}

export function attack() {
  const ip = `198.19.${Math.floor(Math.random() * Number(ATTACKERS))}.7`; // each in a network of its own
  const r = http.post('http://schild:8080/suche', body, { headers: { ...headers(ip), 'Content-Type': 'application/x-www-form-urlencoded' }, timeout: '10s' });
  flood.add(1, { status: String(r.status) });
}
