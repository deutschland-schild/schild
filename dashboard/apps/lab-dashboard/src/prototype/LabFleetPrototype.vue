<script setup lang="ts">
import type { BreadcrumbEntry, CommandEntry, NavGroup, SegmentOption, StatusTone } from '@schild/ui'
import {
  AppShell,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Label,
  NativeSelect,
  PageHeader,
  SegmentedControl,
  Sparkline,
  StatusPill,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Textarea,
  toast,
  TooltipProvider,
  useTheme,
} from '@schild/ui'
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Check,
  FileCode2,
  Globe,
  LayoutGrid,
  Moon,
  Network,
  Plus,
  Server,
  ShieldAlert,
  Sun,
} from '@lucide/vue'
import { computed, reactive, ref } from 'vue'

type RouteId = 'overview' | 'websites' | 'groups' | 'blocks' | 'patterns' | 'rules' | 'federation' | 'peers'
type BlockPropMode = 'off' | 'suggest' | 'auto'
type RuleRolloutMode = 'manual' | 'auto_detect' | 'auto_block'

interface GatewayGroup {
  id: string
  name: string
  desc: string
  blockProp: BlockPropMode
  ruleRollout: RuleRolloutMode
}

interface GatewayNode {
  id: string
  name: string
  group: string
  status: 'ok' | 'attention'
  req24h: number
  stoppedShare: string
  p95: string
  syncAgo: string
}

interface WebsiteItem {
  id: string
  gw: string
  group: string
  status: 'ok' | 'attention'
  req24h: number
  stopped: string
  p95: string
  reason?: string
  trend: number[]
}

interface InboxItem {
  id: string
  title: string
  meta: string
  group: string
  gw: string
  actionType: 'propagate_block' | 'open_rule_modal' | 'dismiss_only'
  ip?: string
  reason?: string
  presetTitle?: string
}

interface BlockItem {
  id: string
  ip: string
  netClass: string
  target: string
  group: string
  origin: string
  reason: string
  expires: string
}

interface PatternItem {
  id: string
  sig: string
  gws: number
  totalGws: number
  hits: number
  crs: string
  origin: string
  status: string
  group: string
}

interface FleetRuleItem {
  id: string
  name: string
  target: string
  group: string
  action: 'detect' | 'block'
  version: string
  hits24h: number
  signed: string
}

const currentPath = ref<string>('/overview')
const fleetFilter = ref<string>('all')
const groupSearch = ref<string>('')

const attachOpen = ref(false)
const ruleOpen = ref(false)
const editGroupOpen = ref(false)
const editingGroupId = ref<string | null>(null)

const newRule = reactive({
  title: '',
  group: 'all',
  action: 'detect' as 'detect' | 'block',
  seclang: `SecRule REQUEST_URI "@streq /xmlrpc.php" "id:7700142,phase:1,t:none,deny,status:403,msg:'XML-RPC multicall abuse',chain"\nSecRule REQUEST_BODY "@contains system.multicall" "t:none"`,
})

const newBlock = reactive({
  ip: '198.51.100.99',
  target: 'all|Alle 6 eigenen Gateways',
  ttl: 'in 24 h',
})

// Fiktive Agentur-Daten (RFC-5737-Testadressen, keine echten Kundendaten)
const groups = ref<GatewayGroup[]>([
  { id: 'wp', name: 'WordPress-Kunden', desc: 'Agentur-WordPress-Seiten mit ähnlichen Angriffsmustern.', blockProp: 'auto', ruleRollout: 'auto_detect' },
  { id: 'shops', name: 'Shops & Checkout', desc: 'Umsatzkritische Shops — Änderungen erst nach Bestätigung ausrollen.', blockProp: 'suggest', ruleRollout: 'manual' },
  { id: 'stage', name: 'Staging & Tests', desc: 'Testumgebungen ohne automatische Sperr-Weitergabe.', blockProp: 'off', ruleRollout: 'auto_detect' },
])

const gateways = ref<GatewayNode[]>([
  { id: 'wp-nord-01', name: 'wp-nord-01', group: 'wp', status: 'ok', req24h: 184200, stoppedShare: '1,6 %', p95: '19 ms', syncAgo: '3 s' },
  { id: 'wp-sued-02', name: 'wp-sued-02', group: 'wp', status: 'ok', req24h: 142800, stoppedShare: '2,1 %', p95: '21 ms', syncAgo: '5 s' },
  { id: 'wp-agency-03', name: 'wp-agency-03', group: 'wp', status: 'ok', req24h: 98400, stoppedShare: '1,1 %', p95: '17 ms', syncAgo: '2 s' },
  { id: 'shop-core-01', name: 'shop-core-01', group: 'shops', status: 'attention', req24h: 312900, stoppedShare: '4,2 %', p95: '31 ms', syncAgo: '4 s' },
  { id: 'shop-core-02', name: 'shop-core-02', group: 'shops', status: 'ok', req24h: 274100, stoppedShare: '2,3 %', p95: '26 ms', syncAgo: '4 s' },
  { id: 'stage-01', name: 'stage-01', group: 'stage', status: 'ok', req24h: 14200, stoppedShare: '0,4 %', p95: '12 ms', syncAgo: '8 s' },
])

const websites = ref<WebsiteItem[]>([
  { id: 'baeckerei-muster.example', gw: 'wp-nord-01', group: 'wp', status: 'ok', req24h: 82400, stopped: '1,4 %', p95: '17 ms', trend: [12, 18, 15, 22, 28, 35, 31, 42, 38, 44, 39, 34, 29, 25, 31, 37] },
  { id: 'kanzlei-berg.example', gw: 'wp-sued-02', group: 'wp', status: 'ok', req24h: 64100, stopped: '2,1 %', p95: '22 ms', trend: [8, 11, 14, 19, 21, 24, 22, 26, 29, 25, 20, 18, 16, 19, 23, 21] },
  { id: 'praxis-mitte.example', gw: 'wp-agency-03', group: 'wp', status: 'ok', req24h: 49300, stopped: '1,1 %', p95: '16 ms', trend: [6, 9, 12, 16, 18, 17, 15, 19, 21, 18, 14, 13, 11, 14, 17, 15] },
  { id: 'shop.werkzeug-nord.example', gw: 'shop-core-01', group: 'shops', status: 'attention', req24h: 194500, stopped: '4,8 %', p95: '34 ms', reason: 'Möglicher Fehlalarm auf /checkout/note (CRS 942100)', trend: [24, 31, 29, 42, 58, 64, 71, 88, 76, 69, 62, 55, 61, 72, 68, 64] },
  { id: 'bikes-sued.example', gw: 'shop-core-02', group: 'shops', status: 'ok', req24h: 162800, stopped: '2,3 %', p95: '26 ms', trend: [19, 23, 28, 34, 41, 45, 42, 49, 52, 48, 44, 39, 36, 41, 47, 45] },
  { id: 'preview.werkzeug-nord.example', gw: 'stage-01', group: 'stage', status: 'ok', req24h: 14200, stopped: '0,4 %', p95: '12 ms', trend: [2, 3, 5, 4, 8, 6, 4, 7, 5, 6, 3, 4, 5, 6, 4, 5] },
])

const inbox = ref<InboxItem[]>([
  {
    id: 'inb-1',
    title: 'Sperre aus shop-core-01 auf Gruppe „Shops & Checkout“ ausrollen?',
    meta: '198.51.100.77 (Hosting) wurde auf shop-core-01 wegen Card-Testing gesperrt · Gruppen-Modus: Vorschlagen',
    group: 'shops',
    gw: 'shop-core-01',
    actionType: 'propagate_block',
    ip: '198.51.100.77',
    reason: 'Card-Testing auf /checkout (via Gruppe: Shops & Checkout)',
  },
  {
    id: 'inb-2',
    title: 'Gleiches Angriffsmuster auf 3 von 3 WordPress-Gateways',
    meta: 'Muster wp/xmlrpc-multicall · 412 Treffer in 30 min · IP-frei in store.db erfasst',
    group: 'wp',
    gw: 'wp-nord-01',
    actionType: 'open_rule_modal',
    presetTitle: 'XML-RPC Multicall blockieren',
  },
  {
    id: 'inb-3',
    title: 'Möglicher Fehlalarm auf shop.werkzeug-nord.example',
    meta: 'CRS 942100 auf /checkout/note · trifft normale Browser-Besucher · shop-core-01',
    group: 'shops',
    gw: 'shop-core-01',
    actionType: 'dismiss_only',
  },
])

const blocks = ref<BlockItem[]>([
  { id: 'blk-1', ip: '198.51.100.42', netClass: 'Hosting', target: 'Gruppe: WordPress-Kunden (3 Gateways)', group: 'wp', origin: 'Automatisch weitergegeben · Ursprung: wp-nord-01', reason: 'XML-RPC Bruteforce', expires: 'in 22 h' },
  { id: 'blk-2', ip: '203.0.113.19', netClass: 'Hosting', target: 'shop-core-01', group: 'shops', origin: 'Lokal ausgelöst (WAF-Wiederholung)', reason: 'SQLi-Scanner', expires: 'in 3 h 40 m' },
  { id: 'blk-3', ip: '192.0.2.88', netClass: 'Hosting', target: 'Alle 6 eigenen Gateways', group: 'all', origin: 'Manuell im Lab ausgerollt', reason: 'Scanner-Welle auf /wp-login.php', expires: 'in 6 d' },
  { id: 'blk-4', ip: '198.51.100.14', netClass: 'Hosting', target: 'Gruppe: WordPress-Kunden (3 Gateways)', group: 'wp', origin: 'Automatisch weitergegeben · Ursprung: wp-sued-02', reason: 'Path-Probing (/.env)', expires: 'in 19 h' },
])

const patterns = ref<PatternItem[]>([
  { id: 'pat-1', sig: 'wp/xmlrpc-multicall', gws: 3, totalGws: 6, hits: 412, crs: 'CRS 920350', origin: 'Hosting-ASNs (DE, NL, US)', status: 'offen', group: 'wp' },
  { id: 'pat-2', sig: 'laravel/env-probe', gws: 5, totalGws: 6, hits: 289, crs: 'CRS 930130', origin: 'Diverse Hosting-ASNs', status: 'Fleet-Regel aktiv (v14)', group: 'all' },
  { id: 'pat-3', sig: 'shop/checkout-card-probe', gws: 2, totalGws: 6, hits: 134, crs: 'Behaviour: rate_limit', origin: 'Hosting-ASNs', status: 'offen', group: 'shops' },
  { id: 'pat-4', sig: 'wp/plugin-readme-enum', gws: 3, totalGws: 6, hits: 97, crs: 'CRS 930120', origin: 'Crawler / Hosting', status: 'beobachten', group: 'wp' },
])

const rules = ref<FleetRuleItem[]>([
  { id: '7700101', name: 'Block /.env und Backup-Probes', target: 'Alle eigenen Gateways', group: 'all', action: 'block', version: 'v14', hits24h: 289, signed: '1-von-1 (Agentur-Lab)' },
  { id: '7700118', name: 'WordPress Author-Scan bremsen', target: 'Gruppe: WordPress-Kunden', group: 'wp', action: 'detect', version: 'v14', hits24h: 84, signed: '1-von-1 (Agentur-Lab)' },
  { id: '7700125', name: 'Shop Checkout-Bot-Header prüfen', target: 'Gruppe: Shops & Checkout', group: 'shops', action: 'detect', version: 'v14', hits24h: 41, signed: '1-von-1 (Agentur-Lab)' },
])

const blockPropOptions: SegmentOption<BlockPropMode>[] = [
  { value: 'off', label: 'Aus' },
  { value: 'suggest', label: 'Vorschlagen' },
  { value: 'auto', label: 'Automatisch' },
]

const ruleRolloutOptions: SegmentOption<RuleRolloutMode>[] = [
  { value: 'manual', label: 'Manuell' },
  { value: 'auto_detect', label: 'Erkennen' },
  { value: 'auto_block', label: 'Sperren' },
]

const routeId = computed<RouteId>(() => {
  const clean = currentPath.value.replace(/^\//, '') as RouteId
  const valid: RouteId[] = ['overview', 'websites', 'groups', 'blocks', 'patterns', 'rules', 'federation', 'peers']
  return valid.includes(clean) ? clean : 'overview'
})

function matchesFilter(item: { group?: string, gw?: string, id?: string }): boolean {
  if (fleetFilter.value === 'all') return true
  if (fleetFilter.value.startsWith('group:')) {
    const gid = fleetFilter.value.slice(6)
    return item.group === gid || item.group === 'all'
  }
  if (fleetFilter.value.startsWith('gw:')) {
    const gwId = fleetFilter.value.slice(3)
    const gw = gateways.value.find(g => g.id === gwId)
    if (item.id === gwId || item.gw === gwId) return true
    if (gw && (item.group === gw.group || item.group === 'all')) return true
    return false
  }
  return true
}

function groupName(id: string): string {
  if (id === 'all') return 'Alle eigenen Gateways'
  return groups.value.find(g => g.id === id)?.name ?? id
}

function fmtNum(n: number): string {
  return n.toLocaleString('de-DE')
}

const filteredGateways = computed(() => {
  if (fleetFilter.value === 'all') return gateways.value
  if (fleetFilter.value.startsWith('group:')) return gateways.value.filter(g => g.group === fleetFilter.value.slice(6))
  if (fleetFilter.value.startsWith('gw:')) return gateways.value.filter(g => g.id === fleetFilter.value.slice(3))
  return gateways.value
})
const filteredWebsites = computed(() => websites.value.filter(matchesFilter))
const filteredInbox = computed(() => inbox.value.filter(matchesFilter))
const filteredBlocks = computed(() => blocks.value.filter(matchesFilter))
const filteredPatterns = computed(() => patterns.value.filter(matchesFilter))
const filteredRules = computed(() => rules.value.filter(matchesFilter))
const filteredGroups = computed(() => {
  const q = groupSearch.value.trim().toLowerCase()
  return groups.value.filter(g => !q || g.name.toLowerCase().includes(q) || g.desc.toLowerCase().includes(q))
})
const editingGroup = computed(() => groups.value.find(g => g.id === editingGroupId.value) ?? null)

const nav = computed<NavGroup[]>(() => [
  {
    label: 'Eigenes Netz · privat',
    items: [
      { to: '/overview', label: 'Übersicht', icon: LayoutGrid, badge: filteredInbox.value.length || undefined },
      { to: '/websites', label: 'Alle Websites', icon: Globe, badge: filteredWebsites.value.length },
      { to: '/groups', label: 'Gateways & Gruppen', icon: Server, badge: groups.value.length },
      { to: '/blocks', label: 'Ereignisse & Sperren', icon: ShieldAlert, badge: filteredBlocks.value.length || undefined },
      { to: '/patterns', label: 'Signale & Muster', icon: Activity, badge: filteredPatterns.value.length },
      { to: '/rules', label: 'Eigene Regeln', icon: FileCode2, badge: filteredRules.value.length },
    ],
  },
  {
    label: 'Verbund & Außen · ohne IPs',
    items: [
      { to: '/federation', label: 'Vorschläge nach außen', icon: ArrowUpRight, badge: 1 },
      { to: '/peers', label: 'Peer-Labs & Relays', icon: Network, badge: 2 },
    ],
  },
])

const scopeBadge = computed<{ tone: StatusTone, label: string }>(() => {
  switch (routeId.value) {
    case 'patterns':
      return { tone: 'info', label: 'Eigenes Netz · ohne IPs' }
    case 'federation':
      return { tone: 'warning', label: 'Nach außen · ohne IPs' }
    case 'peers':
      return { tone: 'warning', label: 'Von & nach außen · k-von-n' }
    case 'blocks':
      return { tone: 'signal', label: 'Eigenes Netz · volle IPs' }
    default:
      return { tone: 'signal', label: 'Eigenes Netz · privat' }
  }
})

const breadcrumbs = computed<BreadcrumbEntry[]>(() => {
  const titles: Record<RouteId, [string, string]> = {
    overview: ['Eigenes Netz', 'Übersicht'],
    websites: ['Eigenes Netz', 'Alle Websites'],
    groups: ['Eigenes Netz', 'Gateways & Gruppen'],
    blocks: ['Eigenes Netz', 'Ereignisse & Sperren'],
    patterns: ['Eigenes Netz', 'Signale & Muster'],
    rules: ['Eigenes Netz', 'Eigene Regeln'],
    federation: ['Verbund & Außen', 'Vorschläge nach außen'],
    peers: ['Verbund & Außen', 'Peer-Labs & Relays'],
  }
  const [zone, page] = titles[routeId.value]
  return [{ label: zone }, { label: page }]
})

const commands = computed<CommandEntry[]>(() => [
  ...groups.value.map(g => ({
    id: `grp:${g.id}`,
    label: `Gruppe: ${g.name}`,
    group: 'Server',
    icon: Server,
    to: `/groups?filter=group:${g.id}`,
  })),
  ...websites.value.map(w => ({
    id: `site:${w.id}`,
    label: w.id,
    group: 'Websites',
    icon: Globe,
    to: `/websites?filter=gw:${w.gw}`,
  })),
])

function navigate(to: string) {
  const [path, query] = to.split('?')
  if (query?.startsWith('filter=')) {
    fleetFilter.value = query.slice(7)
  }
  currentPath.value = path || '/overview'
}

// Intercept anchor clicks from AppSidebar (uses <a href="..."> when no Vue Router is registered)
function handleShellClick(e: MouseEvent) {
  const a = (e.target as HTMLElement | null)?.closest('a[href]')
  if (!a) return
  const href = a.getAttribute('href')
  if (href?.startsWith('/')) {
    e.preventDefault()
    navigate(href)
  }
}

const theme = useTheme()
const isDark = computed(() => theme.value === 'dark' || (theme.value === 'auto' && theme.system.value === 'dark'))
function toggleTheme() {
  theme.value = isDark.value ? 'light' : 'dark'
}

function blockPropPill(mode: BlockPropMode): { tone: StatusTone, label: string } {
  if (mode === 'auto') return { tone: 'signal', label: 'Automatisch' }
  if (mode === 'suggest') return { tone: 'warning', label: 'Vorschlagen' }
  return { tone: 'neutral', label: 'Aus' }
}

function ruleRolloutPill(mode: RuleRolloutMode): { tone: StatusTone, label: string } {
  if (mode === 'auto_block') return { tone: 'danger', label: 'Sperren' }
  if (mode === 'auto_detect') return { tone: 'info', label: 'Erkennen' }
  return { tone: 'neutral', label: 'Manuell' }
}

function openGroupEdit(gid: string) {
  editingGroupId.value = gid
  editGroupOpen.value = true
}

function openRuleModal(preset = '') {
  newRule.title = preset
  ruleOpen.value = true
}

function approveInboxBlock(id: string) {
  const idx = inbox.value.findIndex(x => x.id === id)
  if (idx < 0) return
  const item = inbox.value.splice(idx, 1)[0]!
  const blk: BlockItem = {
    id: `blk-${Date.now()}`,
    ip: item.ip ?? '198.51.100.77',
    netClass: 'Hosting',
    target: `Gruppe: ${groupName(item.group)} (2 Gateways)`,
    group: item.group,
    origin: `Bestätigt · Ursprung: ${item.gw}`,
    reason: item.reason ?? 'Gruppen-Sperre',
    expires: 'in 24 h',
  }
  blocks.value.unshift(blk)
  toast.success(`Sperre für ${blk.ip} auf Gruppe „${groupName(item.group)}“ ausgerollt`, {
    action: {
      label: 'Rückgängig',
      onClick: () => {
        blocks.value = blocks.value.filter(b => b.id !== blk.id)
        inbox.value.splice(idx, 0, item)
      },
    },
  })
}

function dismissInbox(id: string) {
  const idx = inbox.value.findIndex(x => x.id === id)
  if (idx < 0) return
  const item = inbox.value.splice(idx, 1)[0]!
  toast('Eintrag als erledigt markiert', {
    action: {
      label: 'Rückgängig',
      onClick: () => inbox.value.splice(idx, 0, item),
    },
  })
}

function addManualBlock() {
  const ip = newBlock.ip.trim()
  if (!ip) return
  const [grp = 'all', target = 'Alle 6 eigenen Gateways'] = newBlock.target.split('|')
  const blk: BlockItem = {
    id: `blk-${Date.now()}`,
    ip,
    netClass: 'Hosting',
    target,
    group: grp,
    origin: 'Manuell im Lab ausgerollt',
    reason: 'Manuelle Fleet-Sperre',
    expires: newBlock.ttl,
  }
  blocks.value.unshift(blk)
  toast.success(`Sperre für ${ip} im eigenen Netz ausgerollt`, {
    action: {
      label: 'Rückgängig',
      onClick: () => { blocks.value = blocks.value.filter(b => b.id !== blk.id) },
    },
  })
}

function liftBlock(id: string) {
  const idx = blocks.value.findIndex(b => b.id === id)
  if (idx < 0) return
  const item = blocks.value.splice(idx, 1)[0]!
  toast(`Sperre für ${item.ip} aufgehoben`, {
    action: {
      label: 'Rückgängig',
      onClick: () => blocks.value.splice(idx, 0, item),
    },
  })
}

function saveFleetRule() {
  const name = newRule.title.trim() || 'Neue Fleet-Regel'
  rules.value.unshift({
    id: String(7700130 + rules.value.length),
    name,
    target: newRule.group === 'all' ? 'Alle eigenen Gateways' : `Gruppe: ${groupName(newRule.group)}`,
    group: newRule.group,
    action: newRule.action,
    version: 'v15',
    hits24h: 0,
    signed: '1-von-1 (Agentur-Lab)',
  })
  ruleOpen.value = false
  currentPath.value = '/rules'
  toast.success(`Fleet-Regel „${name}“ signiert (v15) und im eigenen Netz ausgerollt`)
}
</script>

<template>
  <TooltipProvider>
    <div class="proto-shell" @click="handleShellClick">
      <AppShell
        app-name="Schild Lab"
        app-subtitle="Fleet & Verbund"
        :nav="nav"
        :current-path="currentPath"
        :breadcrumbs="breadcrumbs"
        :commands="commands"
        home-path="/overview"
        @navigate="navigate"
      >
        <template #sidebar-header>
          <div class="px-1 pt-1 group-data-[collapsible=icon]:hidden">
            <NativeSelect v-model="fleetFilter" aria-label="Gateway- oder Gruppenauswahl" class="w-full bg-card text-xs">
              <option value="all">Alle {{ gateways.length }} Gateways</option>
              <optgroup label="Gateway-Gruppen">
                <option v-for="g in groups" :key="g.id" :value="`group:${g.id}`">
                  Gruppe: {{ g.name }}
                </option>
              </optgroup>
              <optgroup label="Headless-Gateways">
                <option v-for="gw in gateways" :key="gw.id" :value="`gw:${gw.id}`">
                  {{ gw.name }} ({{ groupName(gw.group) }})
                </option>
              </optgroup>
            </NativeSelect>
          </div>
        </template>

        <template #sidebar-footer>
          <div class="space-y-2 p-1 group-data-[collapsible=icon]:hidden">
            <Button variant="ghost" size="sm" class="w-full justify-start gap-2 text-muted-foreground hover:text-foreground" @click="toggleTheme">
              <Sun v-if="isDark" class="size-4" aria-hidden="true" />
              <Moon v-else class="size-4" aria-hidden="true" />
              <span>{{ isDark ? 'Helles Design' : 'Dunkles Design' }}</span>
            </Button>
            <div class="flex items-center justify-between px-2 text-[11px] text-muted-foreground">
              <span>Prototyp · MVP-40</span>
              <span class="font-mono">D116</span>
            </div>
          </div>
        </template>

        <template #status>
          <StatusPill :tone="scopeBadge.tone" size="sm">
            {{ scopeBadge.label }}
          </StatusPill>
        </template>

        <!-- ── VIEW: OVERVIEW ── -->
        <div v-if="routeId === 'overview'" class="space-y-6">
          <PageHeader
            title="Übersicht"
            description="Was auf deinen angebundenen Gateways los ist, was du entscheiden solltest und welche Regeln aktiv sind."
          >
            <template #actions>
              <Button variant="outline" size="sm" @click="attachOpen = true">
                <Plus class="size-4" aria-hidden="true" />
                Gateway anbinden
              </Button>
              <Button size="sm" @click="openRuleModal()">
                Neue Fleet-Regel
              </Button>
            </template>
          </PageHeader>

          <div class="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border bg-card px-4 py-3 text-sm">
            <StatusPill tone="signal" size="sm">
              Grundschutz aktiv
            </StatusPill>
            <span class="min-w-0 flex-1 basis-56 text-muted-foreground">
              Alle {{ filteredGateways.length }} Headless-Gateways sind verbunden · Fleet-Repo v14 · Verbund: 2 Peer-Labs verbunden
            </span>
            <Button variant="link" size="sm" class="h-auto p-0" @click="navigate('/groups')">
              Gruppen &amp; Modi
              <ArrowRight class="size-4" aria-hidden="true" />
            </Button>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Zu entscheiden</CardTitle>
              <CardDescription>Offene Vorschläge aus deinem eigenen Netz — jede Aktion gilt nur für deine Gateways.</CardDescription>
            </CardHeader>
            <CardContent>
              <p v-if="!filteredInbox.length" class="text-sm text-muted-foreground">
                Aktuell gibt es nichts zu entscheiden.
              </p>
              <ul v-else class="-mx-2 divide-y">
                <li v-for="it in filteredInbox" :key="it.id" class="flex flex-wrap items-center justify-between gap-3 px-2 py-3">
                  <div class="min-w-0 flex-1 basis-64">
                    <p class="text-sm font-semibold">
                      {{ it.title }}
                    </p>
                    <p class="mt-0.5 text-xs text-muted-foreground">
                      {{ it.meta }}
                    </p>
                  </div>
                  <div class="flex flex-wrap items-center gap-2">
                    <Button v-if="it.actionType === 'propagate_block'" size="sm" @click="approveInboxBlock(it.id)">
                      Auf Gruppe ausrollen
                    </Button>
                    <Button v-if="it.actionType === 'open_rule_modal'" size="sm" @click="openRuleModal(it.presetTitle)">
                      Fleet-Regel anlegen
                    </Button>
                    <Button variant="outline" size="sm" @click="dismissInbox(it.id)">
                      Erledigt
                    </Button>
                  </div>
                </li>
              </ul>
            </CardContent>
          </Card>

          <section class="space-y-3">
            <p class="text-xs text-muted-foreground">
              {{ filteredWebsites.length }} {{ filteredWebsites.length === 1 ? 'Website läuft' : 'Websites laufen' }} im gewählten Bereich
            </p>
            <div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              <article
                v-for="w in filteredWebsites.slice(0, 3)"
                :key="w.id"
                class="flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-4 transition-colors hover:bg-muted/40"
              >
                <div class="flex items-start justify-between gap-2">
                  <div class="min-w-0">
                    <p class="truncate text-base font-semibold">
                      {{ w.id }}
                    </p>
                    <p class="truncate text-xs text-muted-foreground">
                      Läuft auf 1 Gateway ({{ w.gw }} · {{ groupName(w.group) }})
                    </p>
                  </div>
                  <StatusPill :tone="w.status === 'ok' ? 'success' : 'warning'" size="sm">
                    {{ w.status === 'ok' ? 'OK' : 'Bitte ansehen' }}
                  </StatusPill>
                </div>
                <p v-if="w.reason" class="truncate text-sm text-status-warning">
                  {{ w.reason }}
                </p>
                <dl class="grid grid-cols-3 gap-2 text-sm">
                  <div>
                    <dt class="text-xs text-muted-foreground">
                      Anfragen (24 h)
                    </dt>
                    <dd class="text-lg font-semibold tabular-nums">
                      {{ fmtNum(w.req24h) }}
                    </dd>
                  </div>
                  <div>
                    <dt class="text-xs text-muted-foreground">
                      Gestoppt
                    </dt>
                    <dd class="text-lg font-semibold tabular-nums">
                      {{ w.stopped }}
                    </dd>
                  </div>
                  <div>
                    <dt class="text-xs text-muted-foreground">
                      Antwortzeit p95
                    </dt>
                    <dd class="text-lg font-semibold tabular-nums">
                      {{ w.p95 }}
                    </dd>
                  </div>
                </dl>
                <Sparkline :values="w.trend" :label="`Anfragen von ${w.id}, letzte 24 Stunden`" :width="320" :height="36" class="h-9 w-full" />
              </article>
            </div>
            <Button variant="link" size="sm" class="h-auto p-0" @click="navigate('/websites')">
              Alle {{ filteredWebsites.length }} Websites ansehen
              <ArrowRight class="size-4" aria-hidden="true" />
            </Button>
          </section>
        </div>

        <!-- ── VIEW: WEBSITES ── -->
        <div v-else-if="routeId === 'websites'" class="space-y-6">
          <PageHeader
            title="Alle Websites"
            description="Was auf deinen Websites los ist, auf welchem Gateway sie laufen und was du dir ansehen solltest."
          />
          <div class="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border bg-card px-4 py-3 text-sm">
            <StatusPill tone="signal" size="sm">
              Grundschutz aktiv
            </StatusPill>
            <span class="min-w-0 flex-1 basis-56 text-muted-foreground">
              Alle Werte sind über deine angebundenen Headless-Gateways zusammengeführt.
            </span>
          </div>
          <div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            <article
              v-for="w in filteredWebsites"
              :key="w.id"
              class="flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-4 transition-colors hover:bg-muted/40"
            >
              <div class="flex items-start justify-between gap-2">
                <div class="min-w-0">
                  <p class="truncate text-base font-semibold">
                    {{ w.id }}
                  </p>
                  <p class="truncate text-xs text-muted-foreground">
                    Läuft auf 1 Gateway ({{ w.gw }} · {{ groupName(w.group) }})
                  </p>
                </div>
                <StatusPill :tone="w.status === 'ok' ? 'success' : 'warning'" size="sm">
                  {{ w.status === 'ok' ? 'OK' : 'Bitte ansehen' }}
                </StatusPill>
              </div>
              <p v-if="w.reason" class="truncate text-sm text-status-warning">
                {{ w.reason }}
              </p>
              <dl class="grid grid-cols-3 gap-2 text-sm">
                <div>
                  <dt class="text-xs text-muted-foreground">
                    Anfragen (24 h)
                  </dt>
                  <dd class="text-lg font-semibold tabular-nums">
                    {{ fmtNum(w.req24h) }}
                  </dd>
                </div>
                <div>
                  <dt class="text-xs text-muted-foreground">
                    Gestoppt
                  </dt>
                  <dd class="text-lg font-semibold tabular-nums">
                    {{ w.stopped }}
                  </dd>
                </div>
                <div>
                  <dt class="text-xs text-muted-foreground">
                    Antwortzeit p95
                  </dt>
                  <dd class="text-lg font-semibold tabular-nums">
                    {{ w.p95 }}
                  </dd>
                </div>
              </dl>
              <Sparkline :values="w.trend" :label="`Anfragen von ${w.id}, letzte 24 Stunden`" :width="320" :height="36" class="h-9 w-full" />
            </article>
          </div>
          <p class="text-xs text-muted-foreground">
            Die Zahlen gelten für die letzten 24 Stunden, der Status für die letzten 5 Minuten. Antwortzeit: 95 von 100 Anfragen waren schneller.
          </p>
        </div>

        <!-- ── VIEW: GROUPS (SCALABLE TABLE + EDIT DIALOG) ── -->
        <div v-else-if="routeId === 'groups'" class="space-y-6">
          <PageHeader
            title="Gateways & Gruppen"
            description="Übersicht deiner Gateway-Gruppen und ihrer aktiven Modi. Modi lassen sich pro Gruppe über „Bearbeiten“ ändern."
          >
            <template #actions>
              <Button size="sm" @click="attachOpen = true">
                <Plus class="size-4" aria-hidden="true" />
                Gateway anbinden
              </Button>
            </template>
          </PageHeader>

          <Card>
            <CardHeader class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>Gateway-Gruppen ({{ filteredGroups.length }} von {{ groups.length }})</CardTitle>
                <CardDescription>Kompakte Liste — skaliert auch bei hunderten Kunden- oder Projektgruppen.</CardDescription>
              </div>
              <Input v-model="groupSearch" type="search" placeholder="Gruppen filtern …" class="sm:max-w-60" aria-label="Gruppen filtern" />
            </CardHeader>
            <CardContent class="p-0">
              <div class="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Gruppe</TableHead>
                      <TableHead>Gateways</TableHead>
                      <TableHead>Sperr-Weitergabe</TableHead>
                      <TableHead>Regel-Rollout</TableHead>
                      <TableHead class="text-right" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow v-if="!filteredGroups.length">
                      <TableCell colspan="5" class="py-8 text-center text-muted-foreground">
                        Keine Gruppe gefunden.
                      </TableCell>
                    </TableRow>
                    <TableRow v-for="g in filteredGroups" :key="g.id">
                      <TableCell>
                        <div class="font-semibold">
                          {{ g.name }}
                        </div>
                        <div class="text-xs text-muted-foreground">
                          {{ g.desc }}
                        </div>
                      </TableCell>
                      <TableCell class="tabular-nums">
                        <span class="font-semibold">{{ gateways.filter(gw => gw.group === g.id).length }}</span>
                        <span class="ml-1.5 text-xs text-muted-foreground">
                          ({{ gateways.filter(gw => gw.group === g.id).map(m => m.name).join(', ') }})
                        </span>
                      </TableCell>
                      <TableCell>
                        <StatusPill :tone="blockPropPill(g.blockProp).tone" size="sm">
                          {{ blockPropPill(g.blockProp).label }}
                        </StatusPill>
                      </TableCell>
                      <TableCell>
                        <StatusPill :tone="ruleRolloutPill(g.ruleRollout).tone" size="sm">
                          {{ ruleRolloutPill(g.ruleRollout).label }}
                        </StatusPill>
                      </TableCell>
                      <TableCell class="text-right">
                        <Button variant="outline" size="sm" @click="openGroupEdit(g.id)">
                          Bearbeiten
                        </Button>
                      </TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Leitplanken für automatische Sperr-Weitergabe</CardTitle>
            </CardHeader>
            <CardContent class="grid gap-2 sm:grid-cols-2">
              <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                <span>Kein CGNAT, Mobilfunk oder Tor automatisch (nur Einzel-IPs)</span>
              </div>
              <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                <span>Lokale Allowlist jedes Ziel-Gateways gewinnt immer</span>
              </div>
              <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                <span>Befristet (max. 24 h automatisch) &amp; lokales Audit pro Gateway</span>
              </div>
              <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                <span>Kein Ping-Pong (Loop-Schutz) · verlässt dein eigenes Netz nie</span>
              </div>
            </CardContent>
          </Card>
        </div>

        <!-- ── VIEW: BLOCKS ── -->
        <div v-else-if="routeId === 'blocks'" class="space-y-6">
          <PageHeader
            title="Ereignisse & Sperren"
            description="Aktive IP-Sperren über deine Gateways. Sperren gelten ausschließlich in deinem eigenen Netz und laufen automatisch ab."
          />

          <Card>
            <CardHeader class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>Adresse im eigenen Netz sperren</CardTitle>
                <CardDescription>Sperren bleiben lokal in fleet.db und auf deinen Gateways.</CardDescription>
              </div>
              <StatusPill tone="signal" size="sm">
                Gilt nur in deinem Gateway-Netzwerk
              </StatusPill>
            </CardHeader>
            <CardContent>
              <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 lg:items-end">
                <div class="space-y-1.5">
                  <Label for="blk-ip">IP-Adresse (RFC 5737)</Label>
                  <Input id="blk-ip" v-model="newBlock.ip" class="font-mono" />
                </div>
                <div class="space-y-1.5">
                  <Label for="blk-target">Ziel</Label>
                  <NativeSelect id="blk-target" v-model="newBlock.target" class="w-full">
                    <option value="all|Alle 6 eigenen Gateways">Alle 6 eigenen Gateways</option>
                    <option value="wp|Gruppe: WordPress-Kunden (3 Gateways)">Gruppe: WordPress-Kunden</option>
                    <option value="shops|Gruppe: Shops &amp; Checkout (2 Gateways)">Gruppe: Shops &amp; Checkout</option>
                    <option value="stage|Gruppe: Staging &amp; Tests (1 Gateway)">Gruppe: Staging &amp; Tests</option>
                  </NativeSelect>
                </div>
                <div class="space-y-1.5">
                  <Label for="blk-ttl">Dauer</Label>
                  <NativeSelect id="blk-ttl" v-model="newBlock.ttl" class="w-full">
                    <option value="in 24 h">24 Stunden</option>
                    <option value="in 1 h">1 Stunde</option>
                    <option value="in 7 d">7 Tage (Hosting)</option>
                  </NativeSelect>
                </div>
                <Button variant="destructive" @click="addManualBlock">
                  Sperre ausrollen
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Aktive Sperren ({{ filteredBlocks.length }})</CardTitle>
              <CardDescription>Einschließlich automatisch weitergegebener Gruppen-Sperren.</CardDescription>
            </CardHeader>
            <CardContent class="p-0">
              <div class="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Adresse</TableHead>
                      <TableHead>Ziel</TableHead>
                      <TableHead>Grund &amp; Herkunft</TableHead>
                      <TableHead>Läuft ab</TableHead>
                      <TableHead class="text-right" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow v-for="b in filteredBlocks" :key="b.id">
                      <TableCell>
                        <div class="font-mono font-semibold">
                          {{ b.ip }}
                        </div>
                        <div class="text-xs text-muted-foreground">
                          {{ b.netClass }}
                        </div>
                      </TableCell>
                      <TableCell class="font-medium">
                        {{ b.target }}
                      </TableCell>
                      <TableCell>
                        <div>{{ b.reason }}</div>
                        <div class="text-xs text-muted-foreground">
                          {{ b.origin }}
                        </div>
                      </TableCell>
                      <TableCell class="tabular-nums">
                        {{ b.expires }}
                      </TableCell>
                      <TableCell class="text-right">
                        <Button variant="outline" size="sm" @click="liftBlock(b.id)">
                          Aufheben
                        </Button>
                      </TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </div>

        <!-- ── VIEW: PATTERNS ── -->
        <div v-else-if="routeId === 'patterns'" class="space-y-6">
          <PageHeader
            title="Signale & Muster"
            description="Angriffsmuster aus den IP-freien Signalen deiner eigenen Gateways (store.db)."
          />
          <div class="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border bg-card px-4 py-3 text-sm">
            <StatusPill tone="info" size="sm">
              Ohne Besucher-IPs
            </StatusPill>
            <span class="text-muted-foreground">
              Quelle: nur deine eigenen Gateways · keine Kundendomains, keine Besucher-IPs gespeichert.
            </span>
          </div>
          <Card>
            <CardContent class="p-0">
              <div class="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Muster (action_sig)</TableHead>
                      <TableHead>Gateways</TableHead>
                      <TableHead>Treffer (24 h)</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Aktionen</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow v-for="p in filteredPatterns" :key="p.id">
                      <TableCell>
                        <div class="font-mono font-semibold">
                          {{ p.sig }}
                        </div>
                        <div class="text-xs text-muted-foreground">
                          {{ p.crs }} · {{ p.origin }}
                        </div>
                      </TableCell>
                      <TableCell class="tabular-nums">
                        <span class="font-semibold">{{ p.gws }}</span> / {{ p.totalGws }}
                      </TableCell>
                      <TableCell class="tabular-nums">
                        {{ p.hits }}
                      </TableCell>
                      <TableCell>
                        <StatusPill tone="neutral" :dot="false" size="sm">
                          {{ p.status }}
                        </StatusPill>
                      </TableCell>
                      <TableCell>
                        <div class="flex flex-wrap gap-2">
                          <Button size="sm" @click="openRuleModal(`Regel für ${p.sig}`)">
                            Im eigenen Netz ausrollen
                          </Button>
                          <Button variant="outline" size="sm" @click="navigate('/federation')">
                            Für Verbund vorschlagen
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </div>

        <!-- ── VIEW: RULES ── -->
        <div v-else-if="routeId === 'rules'" class="space-y-6">
          <PageHeader
            title="Eigene Regeln"
            description="Dein internes Fleet-Regel-Repository (1-von-1 signiert) — wird direkt über das RuleRepository-Interface an deine Gateways verteilt."
          >
            <template #actions>
              <Button size="sm" @click="openRuleModal()">
                <Plus class="size-4" aria-hidden="true" />
                Neue Fleet-Regel
              </Button>
            </template>
          </PageHeader>
          <Card>
            <CardContent class="p-0">
              <div class="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Regel</TableHead>
                      <TableHead>Ziel</TableHead>
                      <TableHead>Wirkung</TableHead>
                      <TableHead>Treffer (24 h)</TableHead>
                      <TableHead>Stand</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow v-for="r in filteredRules" :key="r.id">
                      <TableCell>
                        <span class="font-mono font-semibold">{{ r.id }}</span> · <span class="font-medium">{{ r.name }}</span>
                      </TableCell>
                      <TableCell>{{ r.target }}</TableCell>
                      <TableCell>
                        <StatusPill :tone="r.action === 'block' ? 'danger' : 'info'" size="sm">
                          {{ r.action === 'block' ? 'Sperren' : 'Erkennen' }}
                        </StatusPill>
                      </TableCell>
                      <TableCell class="tabular-nums">
                        {{ r.hits24h }}
                      </TableCell>
                      <TableCell class="text-xs text-muted-foreground">
                        {{ r.signed }} · {{ r.version }}
                      </TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </div>

        <!-- ── VIEW: FEDERATION ── -->
        <div v-else-if="routeId === 'federation'" class="space-y-6">
          <PageHeader
            title="Grenze nach außen: Regel für den Verbund vorschlagen"
            description="Dieser Pflicht-Dialog erscheint immer, sobald Daten dein eigenes Netz verlassen und an konfigurierte Peer-Labs gehen."
          >
            <template #eyebrow>
              Verbund &amp; Außen · ohne Besucher-IPs
            </template>
          </PageHeader>

          <Card class="border-status-warning/50">
            <CardHeader class="flex flex-col gap-2 border-b bg-status-warning-subtle sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>Diese Daten verlassen dein eigenes Netz</CardTitle>
                <CardDescription>Ziel: konfigurierte Peer-Labs · wirkt im Verbund erst nach k-von-n-Mitzeichnung.</CardDescription>
              </div>
              <StatusPill tone="warning" size="sm">
                Nach außen · ohne IPs
              </StatusPill>
            </CardHeader>
            <CardContent class="space-y-4 pt-5">
              <div class="grid gap-2 sm:grid-cols-2">
                <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                  <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                  <span>0 Besucher-IPs im Entwurf</span>
                </div>
                <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                  <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                  <span>0 Kundendomains oder interne Hostnamen</span>
                </div>
                <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                  <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                  <span>SecLang-Subset bestanden</span>
                </div>
                <div class="flex items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm">
                  <Check class="size-4 shrink-0 text-status-signal-text" aria-hidden="true" />
                  <span>Privater Fleet-Store bleibt unberührt</span>
                </div>
              </div>
              <div class="space-y-1.5">
                <Label>Exakter IP-freier Entwurf für Peer-Labs</Label>
                <pre class="overflow-x-auto rounded-lg border bg-muted p-3 font-mono text-xs leading-relaxed">SecRule REQUEST_URI "@streq /xmlrpc.php" \
  "id:7700142,phase:1,t:none,deny,status:403,msg:'XML-RPC multicall abuse',chain"
  SecRule REQUEST_BODY "@contains system.multicall" "t:none"</pre>
              </div>
              <div class="flex flex-wrap justify-end gap-2">
                <Button variant="outline" @click="navigate('/patterns')">
                  Abbrechen (bleibt intern)
                </Button>
                <Button @click="toast.success('Regelvorschlag IP-frei an Peer-Labs übergeben')">
                  IP-frei für Verbund vorschlagen
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>

        <!-- ── VIEW: PEERS ── -->
        <div v-else-if="routeId === 'peers'" class="space-y-6">
          <PageHeader
            title="Peer-Labs & Relays"
            description="Klare Trennung zwischen dem, was dein Lab nach außen gibt, und dem, was geprüft von außen hereinkommt."
          >
            <template #eyebrow>
              Verbund &amp; Außen · k-von-n
            </template>
          </PageHeader>
          <div class="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader class="flex flex-row items-center justify-between gap-2">
                <div>
                  <CardTitle>↗ Ausgehend (nach außen)</CardTitle>
                  <CardDescription>Deine freigegebenen Regelvorschläge &amp; Mitzeichnungen.</CardDescription>
                </div>
                <StatusPill tone="warning" size="sm">
                  Ohne IPs
                </StatusPill>
              </CardHeader>
              <CardContent>
                <pre class="overflow-x-auto rounded-lg border bg-muted p-3 font-mono text-xs leading-relaxed">• Vorschlag #7700142 (xmlrpc-multicall) → wartet auf 1 Mitzeichnung
• Öffentliches Merkle-Log: 12 Einträge · 0 Besucher-IPs</pre>
              </CardContent>
            </Card>
            <Card>
              <CardHeader class="flex flex-row items-center justify-between gap-2">
                <div>
                  <CardTitle>↙ Eingehend (von außen)</CardTitle>
                  <CardDescription>Fremdvorschläge konfigurierter Peer-Labs zur Prüfung.</CardDescription>
                </div>
                <StatusPill tone="info" size="sm">
                  Signatur geprüft
                </StatusPill>
              </CardHeader>
              <CardContent>
                <pre class="overflow-x-auto rounded-lg border bg-muted p-3 font-mono text-xs leading-relaxed">• Peer „schild-ref-lab“ (Betreiber B): Vorschlag #7700138
  → Status: zur Prüfung bereit (k = 2 erforderlich)</pre>
              </CardContent>
            </Card>
          </div>
        </div>
      </AppShell>

      <!-- ── DIALOG: EDIT GROUP ── -->
      <Dialog v-model:open="editGroupOpen">
        <DialogContent class="sm:max-w-lg">
          <DialogHeader v-if="editingGroup">
            <DialogTitle>Gruppe: {{ editingGroup.name }}</DialogTitle>
            <DialogDescription>{{ editingGroup.desc }}</DialogDescription>
          </DialogHeader>
          <div v-if="editingGroup" class="space-y-4 py-2">
            <div class="space-y-3 rounded-xl border bg-muted/50 p-4">
              <div class="space-y-1.5">
                <Label>Sperr-Weitergabe in der Gruppe</Label>
                <p class="text-xs text-muted-foreground">
                  Wenn ein Gateway eine IP sperrt, auf die übrigen Gateways dieser Gruppe ausrollen?
                </p>
                <SegmentedControl v-model="editingGroup.blockProp" :options="blockPropOptions" label="Sperr-Weitergabe" />
              </div>
              <div class="border-t pt-3 space-y-1.5">
                <Label>Rollout eigener Fleet-Regeln</Label>
                <p class="text-xs text-muted-foreground">
                  Wie wirken neue eigene Regeln dieser Gruppe auf den Gateways?
                </p>
                <SegmentedControl v-model="editingGroup.ruleRollout" :options="ruleRolloutOptions" label="Regel-Rollout" />
              </div>
            </div>
            <div class="space-y-1.5">
              <Label>Gateways in dieser Gruppe</Label>
              <div class="flex flex-wrap gap-2">
                <StatusPill
                  v-for="m in gateways.filter(gw => gw.group === editingGroup!.id)"
                  :key="m.id"
                  :tone="m.status === 'ok' ? 'signal' : 'warning'"
                  size="sm"
                >
                  <span class="font-mono">{{ m.name }}</span>
                </StatusPill>
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button @click="editGroupOpen = false; toast.success('Gruppen-Modi gespeichert')">
              Fertig
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <!-- ── DIALOG: ATTACH GATEWAY ── -->
      <Dialog v-model:open="attachOpen">
        <DialogContent class="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Headless-Gateway anbinden</DialogTitle>
            <DialogDescription>
              Trust-Roots und Anbindung werden ausschließlich lokal auf dem Gateway-Host eingerichtet.
            </DialogDescription>
          </DialogHeader>
          <div class="space-y-3 py-2">
            <pre class="overflow-x-auto rounded-lg border bg-muted p-3 font-mono text-xs leading-relaxed"># 1. Auf dem Gateway-Host: Tunnel &amp; Token erzeugen
sudo schild dashboard tunnel-setup --lab-key ~/.ssh/schild-lab.pub
sudo schild token add --scope export:read,actions:basic --label "agentur-lab"

# 2. Fleet-Repository &amp; interne Signale in /etc/schild/schild.yaml eintragen</pre>
          </div>
          <DialogFooter>
            <Button @click="attachOpen = false">
              Schließen
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <!-- ── DIALOG: NEW FLEET RULE ── -->
      <Dialog v-model:open="ruleOpen">
        <DialogContent class="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Neue Regel für dein eigenes Netz</DialogTitle>
            <DialogDescription>Wird 1-von-1 signiert und nur an deine eigenen Gateways ausgeliefert.</DialogDescription>
          </DialogHeader>
          <div class="space-y-3 py-2">
            <div class="space-y-1.5">
              <Label for="rule-title">Kurzbeschreibung</Label>
              <Input id="rule-title" v-model="newRule.title" placeholder="z. B. XML-RPC Multicall blockieren" />
            </div>
            <div class="grid gap-3 sm:grid-cols-2">
              <div class="space-y-1.5">
                <Label for="rule-group">Zielgruppe</Label>
                <NativeSelect id="rule-group" v-model="newRule.group" class="w-full">
                  <option value="all">Alle eigenen Gateways</option>
                  <option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option>
                </NativeSelect>
              </div>
              <div class="space-y-1.5">
                <Label for="rule-action">Wirkung</Label>
                <NativeSelect id="rule-action" v-model="newRule.action" class="w-full">
                  <option value="detect">Erkennen (erst beobachten)</option>
                  <option value="block">Sperren (403)</option>
                </NativeSelect>
              </div>
            </div>
            <div class="space-y-1.5">
              <Label for="rule-seclang">SecLang-Regel</Label>
              <Textarea id="rule-seclang" v-model="newRule.seclang" rows="4" class="font-mono text-xs" />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" @click="ruleOpen = false">
              Abbrechen
            </Button>
            <Button @click="saveFleetRule">
              Signieren &amp; im eigenen Netz ausrollen
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  </TooltipProvider>
</template>

<style scoped>
/* Hide the default top-right ThemeToggle of AppShell since theme switching lives cleanly in the bottom-left sidebar footer. */
.proto-shell :deep([data-slot="shell-actions"] > button:last-child) {
  display: none;
}
</style>
