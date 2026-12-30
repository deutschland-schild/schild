// Visitors while run.py reloads schild again and again: half of them on kept connections, half on new ones.
import { Counter } from 'k6/metrics';
import { TREND_STATS, visit } from './visitors.js';
export { handleSummary } from './visitors.js';

const { RATE, RELOADS, SECONDS } = __ENV;
const seen = new Counter('config_seen');
const visitors = (more) => ({ executor: 'constant-arrival-rate', rate: Number(RATE) / 2, duration: `${SECONDS}s`, preAllocatedVUs: 50, maxVUs: 500, ...more });

const thresholds = {};
for (let i = 0; i <= RELOADS; i++) thresholds[`config_seen{config:${i}}`] = ['count>=0'];

export const options = {
  scenarios: { kept: visitors({ env: { CLOSE: '' } }), fresh: visitors({ env: { CLOSE: '1' } }) },
  thresholds, summaryTrendStats: TREND_STATS,
};

export default function () {
  const r = visit('http://schild:8080', {}, __ENV.CLOSE ? { Connection: 'close' } : {});
  seen.add(1, { config: r.headers['X-Config'] || 'none' });
}
