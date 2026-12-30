import { sourceUrl } from '~/utils/release'

const feature = (slug: string) => '/developers/features/' + slug
const contract = (slug: string) => '/developers/contracts/' + slug

const gateway = {
  name: 'Gateway', icon: 'website' as const, area: 'Request path',
  description: 'Each gateway checks requests locally. Its rate limiter uses app presets to match paths like POST /login. You can run one gateway on its own or connect several as peers.',
  links: {
    'Ingress & reverse proxy': feature('ingress-and-proxy'),
    'Website selection': feature('websites-and-scope'),
    'Bots & crawlers': feature('bots-and-crawlers'),
    'Order of checks': contract('ingress-order'),
    'Limits & waiting page': feature('hard-limits-and-waiting-page'),
    'xcaddy profiles': sourceUrl('gateway/caddyplugin/README.md'),
    'Go packages & layers': sourceUrl('gateway/ARCHITECTURE.md'),
  },
}

const presetLayer = {
  name: 'Presets', icon: 'advisory' as const, area: 'behaviour.presets',
  description: 'Presets are built into the gateway’s rate limiter. They match HTTP methods and paths without detecting your framework. Pick an application to inspect its limits.',
  links: {
    'Behaviour & rate limits': feature('behaviour-and-rate-limits'),
    'Preset source': sourceUrl('gateway/feature/behaviour/internal/behaviour_engine/presets.go'),
  },
}

const modules = [
  {
    name: 'Portal API', icon: 'dashboard' as const, area: '/integration/v0',
    description: 'A hosting portal opens a session for one website. Its customers can inspect events, manage exceptions and change access settings for that site.',
    links: {
      'Interactive OpenAPI': '/api?spec=integration',
      'Sessions & permissions': feature('integration-api'),
      'Website scope': contract('website-scope'),
      'Access & maintenance': feature('access-lock-and-maintenance'),
    },
  },
  {
    name: 'Lab server', icon: 'lab' as const, area: 'Private management',
    description: 'The lab server connects to your gateways through the Agent API. Its fleet management feature is in development. Gateways continue to check requests locally.',
    links: {
      'Fleet management': '/developers/roadmap',
      'Agent API': feature('agent-api'),
      'Cluster coordination': feature('cluster'),
    },
  },
  {
    name: 'Relay', icon: 'relay' as const, area: 'Rule distribution',
    description: 'In the federation prototype, relays distribute signed rule bundles from labs. Private Fleet management runs separately from this distribution channel.',
    links: {
      'Network prototype': feature('federated-network-prototype'),
      'Signal format': contract('signal'),
      'Co-signing': contract('cosign'),
      'Relay stream': contract('stream'),
    },
  },
  {
    name: 'Cluster', icon: 'peers' as const, area: 'Gateway peers',
    description: 'A cluster serves the same sites across several gateways. One gateway handles each request. Peers exchange blocks, counters and settings in the background.',
    links: {
      'Peer coordination': feature('cluster'),
      'Cluster protocol': contract('cluster'),
      'Distributed waves': feature('distributed-waves'),
    },
  },
  {
    name: 'Agent API', icon: 'crawler' as const, area: '/agent/v0',
    description: 'Automate gateway operations with a scoped token. Read live metrics, investigate requests or test a rule before applying it.',
    links: {
      'Interactive OpenAPI': '/api',
      'Tokens & operations': feature('agent-api'),
      'Monitoring & requests': feature('monitoring-and-request-ring'),
      'Rules & exceptions': feature('waf-and-rules'),
      'Blocks': feature('allowlist-and-blocks'),
    },
  },
  {
    name: 'Dashboard', icon: 'dashboard' as const, area: '/api/v0 · Internal',
    description: 'The gateway serves its own dashboard. Operators use it to inspect traffic, manage websites and review changes through the internal dashboard API.',
    links: {
      'Dashboard & privacy': feature('gateway-dashboard'),
      'Dashboard OpenAPI': sourceUrl('contracts/api/client-dashboard.openapi.yaml'),
      'Traffic monitoring': feature('monitoring-and-request-ring'),
      'Audit log & host checks': feature('audit-log-and-server-check'),
    },
  },
]

const system = [
  gateway, ...modules,
  {
    name: 'Crawler', icon: 'crawler' as const, area: 'Internet',
    description: 'Search engines and other automated clients also request pages. The gateway checks crawler claims and applies the policy for the requested site.',
    links: { 'Crawler policies': feature('bots-and-crawlers'), 'Rate limits': feature('behaviour-and-rate-limits') },
  },
  {
    name: 'Visitor', icon: 'visitor' as const, area: 'Incoming request',
    description: 'A visitor submits a login form. The browser sends the request to the gateway before the application sees it.',
    links: { 'Request handling': feature('ingress-and-proxy'), 'Browser checks': feature('browser-check') },
  },
  {
    name: 'Application', icon: 'website-unprotected' as const, area: 'Upstream',
    description: 'When the gateway allows a request, Caddy forwards it to your application. For a login, the application still checks the password and creates the session.',
    links: { 'Reverse proxy': feature('ingress-and-proxy'), 'Website settings': feature('websites-and-scope') },
  },
]
export const areas = [
  { title: 'Users & internet', entry: 'Visitor', text: 'Visitors and crawlers send requests to your site.', parts: ['Visitor', 'Crawler'] },
  { title: 'Gateways & cluster', entry: 'Gateway', text: 'One gateway checks each request. Peers share blocks and counters in the background.', parts: ['Gateway', 'Cluster', 'Application', 'Dashboard', 'Agent API', 'Portal API'] },
  { title: 'Lab server', entry: 'Lab server', text: 'The lab server’s fleet management feature will let you group gateways and review events across sites.', parts: ['Lab server', 'Relay'] },
]
const code = (file: string) => sourceUrl('gateway/' + file + '.go')
const gate = {
  ...gateway, name: 'Gate', area: 'feature/hot_path/internal/request_path',
  description: 'Caddy hands each request to the gate. The gate checks access, evaluates rules and decides whether to stop the request or pass it on. Select a module to see how it connects to the gate.',
  links: { 'Gate stages': code('feature/hot_path/internal/request_path/doc'), ...gateway.links },
}
const components = [
  gate,
  {
    name: 'Proxy', icon: 'website-unprotected', area: 'Gate → Proxy',
    description: 'If the gate allows the request, Caddy continues to the next handler. The reverse proxy forwards it to the upstream server.',
    links: { 'Proxy mode': feature('ingress-and-proxy'), 'Caddy handler': code('feature/hot_path/caddymodule/handler') },
  },
  {
    name: 'Browser', icon: 'visitor', area: 'Gate ↔ Browser check',
    description: 'When a policy requires verification, the gate can return a browser challenge before the request reaches the application.',
    links: { 'Browser verification': feature('browser-check'), 'Challenge format': contract('human-check'), 'Gate integration': code('feature/hot_path/internal/request_path/gate') },
  },
  {
    name: 'Rate limits', sync: 'Counters', icon: 'dashboard', area: 'Gate ↔ Rate limits',
    description: 'The gate checks request rates and behaviour scenarios against local counters. A scenario such as waf_repeat blocks a client that keeps tripping WAF rules. Cluster peers share counter updates in the background so a limit can account for traffic across gateways.',
    links: { 'Rate limits': feature('behaviour-and-rate-limits'), 'Resource limits': feature('hard-limits-and-waiting-page'), 'Gate integration': code('feature/hot_path/internal/request_path/gate') },
  },
  {
    name: 'Caddy', sync: 'Routes', icon: 'relay', area: 'Caddy → Gate',
    description: 'The Schild handler sends the request to the gate before a rewrite can change the input under inspection.',
    links: {
      'Ingress': feature('ingress-and-proxy'),
      'Handler order': contract('ingress-order'),
      'Caddy module': code('feature/hot_path/caddymodule/handler'),
      'xcaddy standard profile': code('caddyplugin/standard/standard'),
      'xcaddy minimal WAF': code('caddyplugin/waf/waf'),
    },
  },
  {
    name: 'Access', sync: 'Settings', icon: 'log', area: 'Gate ↔ Access checks',
    description: 'The gate checks the policy for the requested website. Access locks and maintenance rules can stop the request here.',
    links: { 'Access & maintenance': feature('access-lock-and-maintenance'), 'Website scope': feature('websites-and-scope'), 'Access checks': code('feature/accesslock/internal/called_from_hot_path') },
  },
  {
    name: 'WAF', sync: 'Settings', icon: 'shield', area: 'Gate ↔ WAF',
    description: 'The gate runs the firewall inspection with a time budget. Rule matches inform the decision. If inspection fails, the gate returns HTTP 503.',
    links: { 'Rules & exceptions': feature('waf-and-rules'), 'Evaluation': code('feature/waf/internal/request_inspection/inspector'), 'Rule handling': code('feature/waf/internal/request_inspection/rule_effects') },
  },
] as const

const flows = [
  { name: 'Blocks', description: 'When a peer blocks an incident or lifts a block, it shares the signed record. Other peers verify it and update their local state.', spec: 'allowlist-and-blocks' },
  { name: 'Counters', description: 'Peers exchange rate-limit and behaviour counters every second. Each gateway checks requests against its local state without waiting for a peer.', spec: 'behaviour-and-rate-limits' },
  { name: 'Routes', description: 'Peers share website routes created through the dashboard API. Each gateway keeps its own Caddyfile.', spec: 'websites-and-scope' },
  { name: 'Metrics', description: 'Peers share metric buckets and server reports. Operators can inspect cluster traffic from any gateway dashboard.', spec: 'monitoring-and-request-ring' },
  { name: 'Settings', description: 'Peers share rule exceptions and crawler policies. Files deployed by operators, including rules.d, stay on each server.', spec: 'waf-and-rules' },
]
const cluster = modules.find(node => node.icon === 'peers')!

// Route examples mirror gateway/feature/behaviour/internal/behaviour_engine/presets.go.
const login = (path: string) => ({ label: 'Login', path, rate: '10/min', block: true })
const reset = (path: string) => ({ label: 'Password reset', path, rate: '3/10 min', block: true })
const writes = (path: string) => ({ label: 'API writes', path, rate: '60/min · burst 120', block: false })
const search = (path: string) => ({ label: 'Search', path, rate: '30/min', block: false })
const contact = (path: string) => ({ label: 'Contact', path, rate: '5/10 min', block: false })
const presets = {
  Laravel: [login('/login'), reset('/forgot-password'), writes('/api/**')],
  WordPress: [login('/wp-login.php'), reset('/wp-login.php?action=lostpassword'), { ...login('/xmlrpc.php'), label: 'XML-RPC' }, search('/?s=…'), contact('/wp-json/contact-form-7/v1/contact-forms/*/feedback'), writes('/wp-json/**')],
  Joomla: [login('/administrator/index.php'), reset('/index.php?task=reset.request'), search('/index.php?option=com_finder'), writes('/api/**')],
  Drupal: [login('/user/login'), reset('/user/password'), search('/search/**'), contact('/contact/**'), writes('/jsonapi/**')],
  Nextcloud: [login('/index.php/login'), reset('/index.php/lostpassword/email')],
  TYPO3: [login('/typo3/login'), reset('/typo3/login/password-reset/**')],
}

const apps = [
  presetLayer,
  ...Object.entries(presets).map(([name, routes]) => ({
    name, routes, icon: 'app' as const, area: 'behaviour.presets',
    description: 'Schild matches the method and path. Limits apply immediately, without a learning period.',
    links: { 'Rate limit spec': feature('behaviour-and-rate-limits'), 'Preset source': code('feature/behaviour/internal/behaviour_engine/presets') },
  })),
]

const mesh = flows.map(flow => ({
  ...flow, icon: 'peers' as const, area: 'Cluster · Background sync',
  links: { 'Feature spec': feature(flow.spec), ...cluster.links, 'Peer sync code': code('feature/cluster/internal/mesh/mesh') },
}))

export const scenes = { System: system, Gateway: components, 'App presets': apps, Cluster: mesh }
export type Scene = keyof typeof scenes
export type Part = typeof scenes[Scene][number]
