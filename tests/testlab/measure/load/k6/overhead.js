// The same visitors through Caddy and through schild in turns: ROUNDS times SECONDS each.
import { TREND_STATS, visit } from './visitors.js';
export { handleSummary } from './visitors.js';

const { RATE, ROUNDS, SECONDS } = __ENV;
const scenarios = {};
const step = Number(SECONDS) + 2;
for (let i = 0; i < 2 * ROUNDS; i++) {
  const target = i % 2 ? 'schild' : 'caddy';
  scenarios[`${target}_${i}`] = {
    executor: 'constant-arrival-rate', rate: Number(RATE), timeUnit: '1s', duration: `${SECONDS}s`, startTime: `${5 + i * step}s`,
    preAllocatedVUs: 50, maxVUs: 500, gracefulStop: '2s', env: { TARGET: target },
  };
}
for (const target of ['caddy', 'schild']) {
  scenarios[`warm_${target}`] = { executor: 'constant-arrival-rate', rate: 100, duration: '4s', preAllocatedVUs: 20, env: { TARGET: target, WARM: '1' } };
}

// A threshold on a tag makes k6 report the metric for it. These are always met, run.py judges.
const thresholds = {};
for (const t of ['caddy', 'schild']) {
  thresholds[`visitor_ms{target:${t}}`] = ['max>=0'];
  thresholds[`visitor_requests{target:${t}}`] = ['count>=0'];
  thresholds[`visitor_failed{target:${t}}`] = ['count>=0'];
}
export const options = { scenarios, thresholds, summaryTrendStats: TREND_STATS };

export default function () {
  visit(`http://${__ENV.TARGET}:8080`, { target: __ENV.WARM ? 'warm' : __ENV.TARGET });
}
