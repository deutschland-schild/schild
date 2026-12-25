// What a normal visitor sends: pages, searches, a form and a call of an API.
import http from 'k6/http';
import { Counter, Trend } from 'k6/metrics';

const time = new Trend('visitor_ms', true);
const requests = new Counter('visitor_requests');
const failed = new Counter('visitor_failed');

const BROWSER = 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0';
const WORDS = ['schuhe', 'rote jacke', 'fahrrad 28 zoll', 'kaffee', 'lampe & schirm', 'buch'];

const pick = (list) => list[Math.floor(Math.random() * list.length)];

// One of 60,000 addresses, so that nobody sends more than a visitor does.
const address = () => `198.18.${Math.floor(Math.random() * 240)}.${1 + Math.floor(Math.random() * 250)}`;

export const headers = (ip) => ({ 'User-Agent': BROWSER, 'X-Forwarded-For': ip, Accept: 'text/html,*/*;q=0.8', 'Accept-Language': 'de' });

export function visit(base, tags, more = {}) {
  const h = { ...headers(address()), ...more };
  const p = { headers: h, tags, timeout: '10s' };
  const n = Math.random();
  let r;
  if (n < 0.6) {
    r = http.get(`${base}/produkte/${Math.floor(Math.random() * 500)}`, p);
  } else if (n < 0.85) {
    r = http.get(`${base}/suche?q=${encodeURIComponent(pick(WORDS))}&seite=${1 + Math.floor(Math.random() * 9)}`, p);
  } else if (n < 0.95) {
    r = http.post(`${base}/kontakt`, { name: 'Erika Beispiel', email: 'erika@example.org', nachricht: 'Wann ist die Lampe wieder da? Vielen Dank.' }, p);
  } else {
    h['Content-Type'] = 'application/json';
    r = http.post(`${base}/api/warenkorb`, JSON.stringify({ artikel: Math.floor(Math.random() * 500), anzahl: 2, farbe: pick(['rot', 'blau']) }), p);
  }
  requests.add(1, tags);
  time.add(r.timings.duration, tags);
  if (r.status !== 200) failed.add(1, { ...tags, status: String(r.status), error: r.error });
  return r;
}

// Every metric with the values of its tags, as JSON for run.py.
export function handleSummary(data) {
  const out = {};
  for (const [name, m] of Object.entries(data.metrics)) out[name] = m.values;
  return { stdout: JSON.stringify(out) };
}

export const TREND_STATS = ['med', 'p(95)', 'p(99)', 'max', 'count'];
