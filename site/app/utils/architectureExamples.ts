// Short walkthroughs for the references in architecture.ts. Keep the examples local
// so exploring a topic never loads an external page or calls an operator API.
const topics: Record<string, [string, string, string]> = {
  'features/ingress-and-proxy': ['Caddy receives a request', 'Schild checks it', 'An allowed request reaches the upstream server.'],
  'features/websites-and-scope': ['One gateway serves two sites', 'The host selects the site', 'A site-specific block on the shop leaves the blog unchanged.'],
  'features/hard-limits-and-waiting-page': ['Requests arrive together', 'The gateway checks its capacity', 'A waiting page can give visitors a way to retry when capacity returns.'],
  'features/integration-api': ['A customer signs in to the portal', 'The portal opens a session for one site', 'The customer sees events for that site only.'],
  'features/access-lock-and-maintenance': ['A site enters maintenance', 'The gate checks who may enter', 'Other visitors see the maintenance page.'],
  'features/federated-network-prototype': ['A test lab receives signals', 'Operators review and sign rules', 'The relay distributes approved bundles in the test network.'],
  'features/cluster': ['A new gateway joins', 'It synchronizes with its peers', 'It stays out of rotation until the first sync completes.'],
  'features/distributed-waves': ['Many clients send similar requests', 'Schild groups related activity', 'The pattern can become visible even when individual clients send few requests.'],
  'features/waf-and-rules': ['A request matches a firewall rule', 'The gate checks the rule setting', 'A rule in detection mode records the match without blocking on that rule.'],
  'features/behaviour-and-rate-limits': ['POST /login', 'The login preset counts requests', 'The default limit is 10 per minute. This route limit has no learning period.'],
  'features/bots-and-crawlers': ['A client claims to be a crawler', 'Schild checks the claim', 'The applicable crawler policy determines how to handle the request.'],
  'features/browser-check': ['A visitor opens a site', 'The gateway requests verification', 'The browser completes the local check before continuing.'],
  'features/allowlist-and-blocks': ['An operator blocks an address', 'The gate checks the scope', 'A website block applies only to requests for that website.'],
  'features/agent-api': ['An operator issues a token', 'An agent requests monitoring data', 'The gateway checks the token permissions before returning metrics.'],
  'features/monitoring-and-request-ring': ['A request finishes', 'Schild records it in a bounded history', 'Older entries make room for newer requests.'],
  'features/gateway-dashboard': ['An operator opens the dashboard', 'The dashboard reads the internal API', 'The operator can inspect traffic for a selected website.'],
  'features/audit-log-and-server-check': ['A server check runs', 'It reports a configuration finding', 'The operator decides whether to change the server.'],
  'contracts/ingress-order': ['Caddy loads a route', 'Schild validates the handler order', 'A rewrite that could hide the original request before inspection is rejected.'],
  'contracts/website-scope': ['A shop and a blog share a gateway', 'The shop has its own rule setting', 'The blog keeps its own policy.'],
  'contracts/cluster': ['A peer publishes a change', 'Receiving gateways verify the record', 'Each gateway applies accepted changes locally.'],
  'contracts/signal': ['A test gateway observes an event', 'It selects permitted fields', 'The test lab receives a signal without the client IP address.'],
  'contracts/cosign': ['A rule bundle is proposed', 'Independent operators sign it', 'The verifier checks that enough distinct operators approved it.'],
  'contracts/stream': ['A relay connection drops', 'The test client reconnects', 'The stream resumes from its last known position.'],
  'contracts/human-check': ['A website requests verification', 'The gateway issues a challenge', 'The gateway verifies the answer locally without a third-party service.'],
  'roadmap': ['Group your gateways on the lab server', 'Review events for the group or one gateway', 'Fleet v1 is designed to let you apply a temporary block to the selected gateways.'],
  '/api': ['GET /agent/v0/status', 'GET /agent/v0/monitoring/now', 'An agent can check site status and then inspect current traffic.'],
  '/api?spec=integration': ['POST /integration/v0/sessions', 'GET /integration/v0/report', 'The portal opens a session and requests the report for the selected site.'],
}

export function explain(url: string) {
  const example = topics[url.replace('/developers/', '')]
  if (example) return example
  const path = url.split('/blob/main/').pop()!
  const file = path.split('/').pop()!
  return [path.slice(0, -file.length), file, sourceNotes[path] ?? sourceNotes[file] ?? 'Open the source to inspect this implementation.']
}

const sourceNotes: Record<string, string> = {
  'ARCHITECTURE.md': 'See how the gate handles requests, how a module comes to work, and what a module can do.',
  'gateway/caddyplugin/README.md': 'Build a custom Caddy with xcaddy using the standard or minimal WAF profile, or compose your own set of Schild modules.',
  'client-dashboard.openapi.yaml': 'The dashboard uses this contract to read traffic data and manage websites.',
  'doc.go': 'Follow the gate from its initial checks through evaluation to the handoff to Caddy.',
  'handler.go': 'The Caddy HTTP handler passes each request to the gate and continues only when allowed.',
  'gate.go': 'Runs the hot-path stages in order: allowlist, access checks, browser verification, behaviour, rate limits and WAF.',
  'called_from_hot_path.go': 'Applies access locks and maintenance rules to a request on the hot path.',
  'inspector.go': 'Runs the Coraza firewall inspection against a request within its time budget.',
  'rule_effects.go': 'Translates rule matches and website exceptions into the decision of the gate.',
  'presets.go': 'Compare the built-in paths, HTTP methods and default limits for each application.',
  'mesh.go': 'Follow the background exchange between gateways while each peer serves its own requests.',
  'standard.go': 'The full xcaddy profile: imports the Schild core and every gateway module.',
  'waf.go': 'The minimal xcaddy profile: imports only the limits, storage and WAF modules.',
}
