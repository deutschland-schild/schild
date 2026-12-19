// Scalar configuration for the API reference at /api. Scalar is bundled from npm (no CDN): no telemetry, no Scalar
// fonts, no agent or MCP features, light mode only, themed with the brand tokens (docs/brand/tokens.css).
// No "Test Request": both gateway APIs listen on loopback/private interfaces and refuse requests with an Origin header.
export const API_SPEC_URL = '/api/gateway-agent.openapi.json'

export const API_SPECS = [
  {
    id: 'agent',
    label: 'Gateway Agent API',
    subtitle: 'Loopback automation & coding agents (127.0.0.1:8789)',
    url: '/api/gateway-agent.openapi.json',
  },
  {
    id: 'integration',
    label: 'Portal Integration API',
    subtitle: 'Hoster & agency customer portals (127.0.0.1:8790)',
    url: '/api/integration.openapi.json',
  },
] as const

export type ApiSpecId = (typeof API_SPECS)[number]['id']

const SCALAR_CUSTOM_CSS = `
.light-mode {
  --scalar-font: "Inter Variable", ui-sans-serif, system-ui, sans-serif;
  --scalar-font-code: "JetBrains Mono Variable", ui-monospace, monospace;
  --scalar-background-1: #ffffff;
  --scalar-background-2: #f6f9fc;
  --scalar-background-3: #edf2f8;
  --scalar-background-card: #ffffff;
  --scalar-background-accent: #ecfdf5;
  --scalar-color-1: #0a1a33;
  --scalar-color-2: #5b6b82;
  --scalar-color-3: #5b6b82;
  --scalar-color-accent: #0b6e30;
  --scalar-border-color: #d8e2ee;
  --scalar-radius: 0.5rem;
  --scalar-radius-lg: 0.75rem;
  --scalar-radius-xl: 1rem;
}
.light-mode .t-doc__sidebar {
  --scalar-sidebar-background-1: #f6f9fc;
  --scalar-sidebar-item-active-background: #edf2f8;
  --scalar-sidebar-color-active: #0a1a33;
}
`

export function scalarConfiguration(url: string = API_SPEC_URL) {
  return {
    url,
    theme: 'none' as const,
    customCss: SCALAR_CUSTOM_CSS,
    layout: 'modern' as const,
    withDefaultFonts: false,
    hideDarkModeToggle: true,
    forceDarkModeState: 'light' as const,
    darkMode: false,
    telemetry: false,
    showDeveloperTools: 'never' as const,
    agent: { disabled: true },
    mcp: { disabled: true },
    hideTestRequestButton: true,
    hideClientButton: true,
    proxyUrl: '',
    documentDownloadType: 'json' as const,
    defaultOpenFirstTag: true,
  }
}
