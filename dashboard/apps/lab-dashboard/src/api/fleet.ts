import { apiUrl } from './client'
import { getCsrfToken } from './auth-state'

export type BlockPropMode = 'off' | 'suggest' | 'auto'
export type RuleRolloutMode = 'manual' | 'auto_detect' | 'auto_block'

export interface FleetGroup {
  id: string
  tenant_id: string
  name: string
  description?: string
  block_propagation: BlockPropMode
  rule_rollout: RuleRolloutMode
  updated_at: string
}

export interface FleetWebsite {
  id: string
  label?: string
  gateway_id: string
  gateway: string
  group_id: string
  mode?: string
  status: string
  requests_24h: number
  stopped_24h: number
  requests_per_s?: number
  blocked_pct?: number
  latency_p95_ms: number
  reason?: string
}

export interface FleetGatewayMetrics {
  requests_per_s: number
  blocked_pct: number
  latency_p95_ms: number
  active_blocks: number
  stream_mode: 'sse' | 'poll' | 'off'
  updated_at: string
}

export interface FleetEvent {
  id: string
  time: string
  gateway_id: string
  gateway: string
  group_id: string
  site?: string
  type: string
  outcome: string
  score: number
  net_class?: string
  rule_id?: string
  summary?: string
  incident_id?: string
  source: 'sse' | 'poll'
}

export interface FleetEventsResponse {
  items: FleetEvent[]
  total: number
  live_streams: number
}

export interface FleetGateway {
  id: string
  tenant_id: string
  name: string
  endpoint: string
  has_token: boolean
  group_id: string
  status: 'ok' | 'attention' | 'unreachable'
  version?: string
  last_sync_at?: string
  last_error?: string
  metrics?: FleetGatewayMetrics
  websites?: FleetWebsite[]
  created_at: string
}

export interface FleetBlock {
  id: string
  ip: string
  net_class?: string
  group_id?: string
  origin_gateway?: string
  origin_kind: string
  reason: string
  duration_s: number
  created_at: string
  expires_at: string
  targets?: string[]
}

export interface FleetRule {
  id: string
  name: string
  group_id: string
  action: 'detect' | 'block'
  seclang: string
  version: number
  created_at: string
}

export interface FleetInboxItem {
  id: string
  kind: string
  title: string
  detail: string
  group_id: string
  origin_gateway: string
  ip: string
  duration_s: number
  reason: string
  created_at: string
}

export interface FleetOverview {
  gateways: FleetGateway[]
  groups: FleetGroup[]
  websites: FleetWebsite[]
  blocks: FleetBlock[]
  rules: FleetRule[]
  inbox: FleetInboxItem[]
  rule_version: number
  gateways_ok: number
  gateways_total: number
  event_count: number
  live_streams: number
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = getCsrfToken()
    if (csrf) headers['X-CSRF-Token'] = csrf
  }
  const resp = await globalThis.fetch(apiUrl(path), {
    method,
    credentials: 'same-origin',
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`
    try {
      const p = await resp.json() as { detail?: string, title?: string }
      msg = p.detail || p.title || msg
    }
    catch { /* keep status */ }
    throw new Error(msg)
  }
  if (resp.status === 204) return undefined as T
  return resp.json() as Promise<T>
}

export const fleetApi = {
  overview: () => req<FleetOverview>('GET', '/fleet/overview'),
  events: (params?: { group_id?: string, gateway_id?: string, outcome?: string, min_score?: number, q?: string, limit?: number }) => {
    const sp = new URLSearchParams()
    if (params?.group_id) sp.set('group_id', params.group_id)
    if (params?.gateway_id) sp.set('gateway_id', params.gateway_id)
    if (params?.outcome) sp.set('outcome', params.outcome)
    if (params?.min_score && params.min_score > 0) sp.set('min_score', String(params.min_score))
    if (params?.q) sp.set('q', params.q)
    if (params?.limit) sp.set('limit', String(params.limit))
    const qs = sp.toString()
    return req<FleetEventsResponse>('GET', `/fleet/events${qs ? `?${qs}` : ''}`)
  },
  saveGroup: (g: Partial<FleetGroup> & { id?: string }) =>
    g.id ? req<FleetGroup>('PATCH', `/fleet/groups/${encodeURIComponent(g.id)}`, g) : req<FleetGroup>('POST', '/fleet/groups', g),
  saveGateway: (g: { id?: string, name: string, endpoint: string, token?: string, group_id: string }) =>
    g.id ? req<FleetGateway>('PATCH', `/fleet/gateways/${encodeURIComponent(g.id)}`, g) : req<FleetGateway>('POST', '/fleet/gateways', g),
  deleteGateway: (id: string) => req<void>('DELETE', `/fleet/gateways/${encodeURIComponent(id)}`),
  syncGateway: (id: string) => req<FleetGateway>('POST', `/fleet/gateways/${encodeURIComponent(id)}/sync`),
  createBlock: (b: { ip: string, group_id?: string, gateway_id?: string, duration_s: number, reason: string }) =>
    req<FleetBlock>('POST', '/fleet/blocks', b),
  liftBlock: (id: string, reason = 'Im Lab aufgehoben') =>
    req<void>('POST', `/fleet/blocks/${encodeURIComponent(id)}/lift`, { reason }),
  createRule: (r: { name: string, group_id: string, action: 'detect' | 'block', seclang: string }) =>
    req<FleetRule>('POST', '/fleet/rules', r),
  deleteRule: (id: string) => req<void>('DELETE', `/fleet/rules/${encodeURIComponent(id)}`),
  approveInbox: (id: string) => req<FleetBlock>('POST', `/fleet/inbox/${encodeURIComponent(id)}/approve`),
  dismissInbox: (id: string) => req<void>('POST', `/fleet/inbox/${encodeURIComponent(id)}/dismiss`),
}
