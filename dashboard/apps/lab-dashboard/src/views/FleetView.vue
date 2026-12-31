<script setup lang="ts">
import type { SegmentOption, StatusTone } from '@schild/ui'
import type { BlockPropMode, FleetEvent, FleetGroup, FleetOverview, RuleRolloutMode } from '@/api/fleet'
import {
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
  StatusPill,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
  toast,
} from '@schild/ui'
import { Plus, RefreshCw } from '@lucide/vue'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { fleetApi } from '@/api/fleet'

const data = ref<FleetOverview | null>(null)
const events = ref<FleetEvent[]>([])
const loading = ref(false)
const errText = ref('')
const activeTab = ref('websites')
const scopeFilter = ref('all') // 'all' | 'group:<id>' | 'gw:<id>'
const groupSearch = ref('')
const siteSearch = ref('')
const eventOutcome = ref('')
const eventMinScore = ref('0')
const eventSearch = ref('')
let pollTimer: ReturnType<typeof setInterval> | null = null

const attachOpen = ref(false)
const groupEditOpen = ref(false)
const newGroupOpen = ref(false)
const newRuleOpen = ref(false)
const editingGroup = ref<FleetGroup | null>(null)

const gwForm = ref({ name: '', endpoint: 'http://127.0.0.1:18789', token: '', group_id: 'default' })
const grpForm = ref({ name: '', description: '', block_propagation: 'off' as BlockPropMode, rule_rollout: 'manual' as RuleRolloutMode })
const blkForm = ref({ ip: '', group_id: 'all', duration_s: 86400, reason: '' })
const ruleForm = ref({
  name: '',
  group_id: 'all',
  action: 'detect' as 'detect' | 'block',
  seclang: `SecRule REQUEST_URI "@streq /xmlrpc.php" "id:7700142,phase:2,deny,status:403,log,severity:'CRITICAL',rev:'1',msg:'XML-RPC multicall',t:none,chain"\nSecRule REQUEST_BODY "@contains system.multicall" "t:none"`,
})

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

const selectedGroupID = computed(() => scopeFilter.value.startsWith('group:') ? scopeFilter.value.slice(6) : '')
const selectedGatewayID = computed(() => scopeFilter.value.startsWith('gw:') ? scopeFilter.value.slice(3) : '')

const groupNameMap = computed(() => {
  const m = new Map<string, string>()
  for (const g of data.value?.groups ?? []) m.set(g.id, g.name)
  return m
})

const scopedGateways = computed(() => {
  const list = data.value?.gateways ?? []
  if (selectedGatewayID.value) return list.filter(g => g.id === selectedGatewayID.value)
  if (selectedGroupID.value) return list.filter(g => g.group_id === selectedGroupID.value)
  return list
})

const filteredWebsites = computed(() => {
  const q = siteSearch.value.trim().toLowerCase()
  return (data.value?.websites ?? []).filter((w) => {
    if (selectedGatewayID.value && w.gateway_id !== selectedGatewayID.value) return false
    if (selectedGroupID.value && w.group_id !== selectedGroupID.value) return false
    if (!q) return true
    const grp = groupNameMap.value.get(w.group_id) ?? ''
    return (w.label ?? w.id).toLowerCase().includes(q)
      || w.gateway.toLowerCase().includes(q)
      || grp.toLowerCase().includes(q)
  })
})

const fleetMetricsSummary = computed(() => {
  const gws = scopedGateways.value
  let rps = 0
  let blockedWeighted = 0
  let p95Max = 0
  let streams = 0
  for (const g of gws) {
    if (g.metrics) {
      rps += g.metrics.requests_per_s
      blockedWeighted += g.metrics.requests_per_s * g.metrics.blocked_pct
      if (g.metrics.latency_p95_ms > p95Max) p95Max = g.metrics.latency_p95_ms
      if (g.metrics.stream_mode === 'sse') streams++
    }
  }
  const blockedPct = rps > 0 ? blockedWeighted / rps : 0
  return { rps, blockedPct, p95Max, streams }
})

const filteredGroups = computed(() => {
  const q = groupSearch.value.trim().toLowerCase()
  return (data.value?.groups ?? []).filter(g => !q || g.name.toLowerCase().includes(q) || (g.description ?? '').toLowerCase().includes(q))
})

function outcomePill(outcome: string): { tone: StatusTone, label: string } {
  if (outcome === 'blocked') return { tone: 'danger', label: 'Gestoppt' }
  if (outcome === 'would_block') return { tone: 'warning', label: 'Erkannt' }
  return { tone: 'neutral', label: 'Durchgelassen' }
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  }
  catch {
    return iso
  }
}

function blockFromEvent(ev: FleetEvent) {
  blkForm.value.group_id = ev.group_id || 'all'
  blkForm.value.reason = `${ev.site || ev.gateway}: ${ev.summary || ev.type}`.slice(0, 140)
  activeTab.value = 'blocks'
  toast('Sperr-Formular mit Gruppe & Grund vorausgefüllt')
}

async function loadEvents() {
  try {
    const res = await fleetApi.events({
      group_id: selectedGroupID.value || undefined,
      gateway_id: selectedGatewayID.value || undefined,
      outcome: eventOutcome.value || undefined,
      min_score: Number(eventMinScore.value) || 0,
      q: eventSearch.value.trim() || undefined,
      limit: 200,
    })
    events.value = res.items
  }
  catch { /* handled on main load */ }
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

async function load() {
  loading.value = true
  errText.value = ''
  try {
    const [ov] = await Promise.all([fleetApi.overview(), loadEvents()])
    data.value = ov
  }
  catch (e) {
    errText.value = e instanceof Error ? e.message : 'Fleet-Daten konnten nicht geladen werden.'
  }
  finally {
    loading.value = false
  }
}

async function saveGateway() {
  try {
    await fleetApi.saveGateway({ ...gwForm.value })
    attachOpen.value = false
    gwForm.value.name = ''
    gwForm.value.token = ''
    toast.success('Gateway gespeichert')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Speichern fehlgeschlagen')
  }
}

async function syncGateway(id: string) {
  try {
    await fleetApi.syncGateway(id)
    toast.success('Gateway synchronisiert')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Sync fehlgeschlagen')
    await load()
  }
}

function openGroupEdit(g: FleetGroup) {
  editingGroup.value = { ...g }
  groupEditOpen.value = true
}

async function saveEditingGroup() {
  if (!editingGroup.value) return
  try {
    await fleetApi.saveGroup(editingGroup.value)
    groupEditOpen.value = false
    toast.success(`Gruppe „${editingGroup.value.name}“ gespeichert`)
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Speichern fehlgeschlagen')
  }
}

async function createGroup() {
  try {
    await fleetApi.saveGroup({ ...grpForm.value })
    newGroupOpen.value = false
    grpForm.value.name = ''
    grpForm.value.description = ''
    toast.success('Gruppe angelegt')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Anlegen fehlgeschlagen')
  }
}

async function createBlock() {
  try {
    await fleetApi.createBlock({
      ip: blkForm.value.ip,
      group_id: blkForm.value.group_id,
      duration_s: Number(blkForm.value.duration_s),
      reason: blkForm.value.reason || 'Manuelle Fleet-Sperre',
    })
    blkForm.value.ip = ''
    blkForm.value.reason = ''
    toast.success('Sperre im eigenen Netz ausgerollt')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Sperre fehlgeschlagen')
  }
}

async function liftBlock(id: string) {
  try {
    await fleetApi.liftBlock(id)
    toast.success('Sperre aufgehoben')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Aufheben fehlgeschlagen')
  }
}

async function createRule() {
  try {
    await fleetApi.createRule({ ...ruleForm.value })
    newRuleOpen.value = false
    ruleForm.value.name = ''
    toast.success('Fleet-Regel geprüft & gespeichert')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Regel ungültig')
  }
}

async function approveInbox(id: string) {
  try {
    await fleetApi.approveInbox(id)
    toast.success('Gruppen-Sperre ausgerollt')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Ausrollen fehlgeschlagen')
  }
}

async function dismissInbox(id: string) {
  try {
    await fleetApi.dismissInbox(id)
    toast('Eintrag verworfen')
    await load()
  }
  catch (e) {
    toast.error(e instanceof Error ? e.message : 'Fehler')
  }
}

watch([scopeFilter, eventOutcome, eventMinScore, eventSearch], () => {
  void loadEvents()
})

onMounted(() => {
  void load()
  pollTimer = setInterval(() => {
    void loadEvents()
  }, 5000)
})

onUnmounted(() => {
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      title="Gateways"
      description="Deine angebundenen Gateways, Websites, Live-Ereignisse, Gruppen, Sperren und eigenen Regeln. Alle Flotten-Daten bleiben lokal in fleet.db."
    >
      <template #eyebrow>
        Flotte
      </template>
      <template #actions>
        <Button variant="outline" size="sm" :disabled="loading" @click="load">
          <RefreshCw class="size-4" aria-hidden="true" />
          Aktualisieren
        </Button>
        <Button size="sm" @click="attachOpen = true">
          <Plus class="size-4" aria-hidden="true" />
          Gateway anbinden
        </Button>
      </template>
    </PageHeader>

    <div class="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border bg-card px-6 py-3.5 text-sm shadow-sm">
      <StatusPill v-if="(data?.live_streams ?? 0) > 0" tone="info" size="sm">
        SSE live ({{ data?.live_streams }}/{{ data?.gateways_total }})
      </StatusPill>
      <span v-if="data" class="min-w-0 flex-1 basis-56 text-muted-foreground">
        {{ data.gateways_ok }} von {{ data.gateways_total }} Gateways erreichbar · {{ data.groups.length }} Gruppen · Fleet-Repo v{{ data.rule_version }}
      </span>
      <span v-else-if="errText" class="text-status-danger">{{ errText }}</span>
      <div v-if="data" class="w-full sm:w-64">
        <NativeSelect v-model="scopeFilter" aria-label="Flotten-Bereich filtern">
          <option value="all">
            Alle Gateways ({{ data.gateways_total }})
          </option>
          <optgroup v-if="data.groups.length" label="Nach Gruppe">
            <option v-for="g in data.groups" :key="g.id" :value="`group:${g.id}`">
              Gruppe: {{ g.name }}
            </option>
          </optgroup>
          <optgroup v-if="data.gateways.length" label="Einzelnes Gateway">
            <option v-for="gw in data.gateways" :key="gw.id" :value="`gw:${gw.id}`">
              Gateway: {{ gw.name }}
            </option>
          </optgroup>
        </NativeSelect>
      </div>
    </div>

    <!-- Fleet KPI strip -->
    <div v-if="data" class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <Card>
        <CardContent>
          <p class="text-xs font-medium text-muted-foreground">
            Gateways &amp; Live-Streams
          </p>
          <p class="mt-1 text-2xl font-semibold tabular-nums">
            {{ scopedGateways.filter(g => g.status === 'ok').length }} / {{ scopedGateways.length }}
          </p>
          <p class="mt-0.5 text-xs text-muted-foreground">
            {{ fleetMetricsSummary.streams }}× SSE-Stream aktiv
          </p>
        </CardContent>
      </Card>
      <Card>
        <CardContent>
          <p class="text-xs font-medium text-muted-foreground">
            Websites im Bereich
          </p>
          <p class="mt-1 text-2xl font-semibold tabular-nums">
            {{ filteredWebsites.length }}
          </p>
          <p class="mt-0.5 text-xs text-muted-foreground">
            {{ filteredWebsites.filter(w => w.status === 'ok').length }}× Grundschutz aktiv
          </p>
        </CardContent>
      </Card>
      <Card>
        <CardContent>
          <p class="text-xs font-medium text-muted-foreground">
            Traffic &amp; Blockrate
          </p>
          <p class="mt-1 text-2xl font-semibold tabular-nums">
            {{ fleetMetricsSummary.rps.toFixed(1) }} req/s
          </p>
          <p class="mt-0.5 text-xs text-muted-foreground">
            {{ fleetMetricsSummary.blockedPct.toFixed(1) }} % gestoppt
          </p>
        </CardContent>
      </Card>
      <Card>
        <CardContent>
          <p class="text-xs font-medium text-muted-foreground">
            Antwortzeit p95 (max)
          </p>
          <p class="mt-1 text-2xl font-semibold tabular-nums">
            {{ fleetMetricsSummary.p95Max.toFixed(0) }} ms
          </p>
          <p class="mt-0.5 text-xs text-muted-foreground">
            {{ data.event_count }} Ereignisse im Ringpuffer
          </p>
        </CardContent>
      </Card>
    </div>

    <!-- Inbox -->
    <Card v-if="data?.inbox?.length">
      <CardHeader>
        <CardTitle>Zu entscheiden ({{ data.inbox.length }})</CardTitle>
        <CardDescription>Vorgeschlagene Gruppen-Sperren aus deinem eigenen Netz.</CardDescription>
      </CardHeader>
      <CardContent>
        <ul class="divide-y">
          <li v-for="it in data.inbox" :key="it.id" class="flex flex-wrap items-center justify-between gap-3 py-3">
            <div class="min-w-0 flex-1 basis-64">
              <p class="text-sm font-semibold">
                {{ it.title }}
              </p>
              <p class="text-xs text-muted-foreground">
                {{ it.detail }}
              </p>
            </div>
            <div class="flex flex-wrap gap-2">
              <Button size="sm" @click="approveInbox(it.id)">
                Auf Gruppe ausrollen
              </Button>
              <Button variant="outline" size="sm" @click="dismissInbox(it.id)">
                Verwerfen
              </Button>
            </div>
          </li>
        </ul>
      </CardContent>
    </Card>

    <Tabs v-model="activeTab" class="space-y-4">
      <TabsList class="flex-wrap">
        <TabsTrigger value="websites">
          Websites &amp; Metriken ({{ filteredWebsites.length }})
        </TabsTrigger>
        <TabsTrigger value="events">
          Ereignisse ({{ events.length }})
        </TabsTrigger>
        <TabsTrigger value="groups">
          Gruppen &amp; Gateways
        </TabsTrigger>
        <TabsTrigger value="blocks">
          Sperren ({{ data?.blocks?.length ?? 0 }})
        </TabsTrigger>
        <TabsTrigger value="rules">
          Eigene Regeln ({{ data?.rules?.length ?? 0 }})
        </TabsTrigger>
      </TabsList>

      <!-- WEBSITES & METRIKEN -->
      <TabsContent value="websites" class="space-y-4">
        <Card>
          <CardHeader class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Websites über alle Gateways</CardTitle>
              <CardDescription>Status, Modus und Live-Metriken je Website aus deinem eigenen Netz.</CardDescription>
            </div>
            <Input v-model="siteSearch" type="search" placeholder="Website, Gateway oder Gruppe filtern …" class="sm:w-72" />
          </CardHeader>
          <CardContent class="p-0">
            <div class="overflow-x-auto">
              <Table class="[&_th:first-child]:pl-6 [&_td:first-child]:pl-6 [&_th:last-child]:pr-6 [&_td:last-child]:pr-6">
                <TableHeader>
                  <TableRow>
                    <TableHead>Website</TableHead>
                    <TableHead>Gateway &amp; Gruppe</TableHead>
                    <TableHead>Modus</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead class="text-right">
                      Anfragen/s
                    </TableHead>
                    <TableHead class="text-right">
                      Gestoppt
                    </TableHead>
                    <TableHead class="text-right">
                      p95
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <TableRow v-for="w in filteredWebsites" :key="`${w.gateway_id}:${w.id}`">
                    <TableCell class="font-medium">
                      {{ w.label || w.id }}
                    </TableCell>
                    <TableCell class="text-xs text-muted-foreground">
                      <span class="font-mono text-foreground">{{ w.gateway }}</span>
                      <span> · {{ groupNameMap.get(w.group_id) || w.group_id }}</span>
                    </TableCell>
                    <TableCell>
                      <StatusPill
                        :tone="w.mode === 'off' ? 'danger' : (w.mode === 'detect' || w.mode === 'observe' ? 'warning' : 'neutral')"
                        size="sm"
                      >
                        {{ w.mode === 'off' ? 'Aus' : (w.mode === 'detect' || w.mode === 'observe' ? 'Erkennen' : 'Grundschutz') }}
                      </StatusPill>
                    </TableCell>
                    <TableCell>
                      <StatusPill :tone="w.status === 'ok' ? 'signal' : (w.status === 'attention' ? 'warning' : 'danger')" size="sm">
                        {{ w.status === 'ok' ? 'OK' : w.status }}
                      </StatusPill>
                    </TableCell>
                    <TableCell class="text-right font-mono text-xs tabular-nums">
                      {{ (w.requests_per_s ?? 0).toFixed(1) }}
                    </TableCell>
                    <TableCell class="text-right font-mono text-xs tabular-nums">
                      {{ (w.blocked_pct ?? 0).toFixed(1) }} %
                    </TableCell>
                    <TableCell class="text-right font-mono text-xs tabular-nums">
                      {{ (w.latency_p95_ms ?? 0).toFixed(0) }} ms
                    </TableCell>
                  </TableRow>
                  <TableRow v-if="filteredWebsites.length === 0">
                    <TableCell colspan="7" class="py-8 text-center text-sm text-muted-foreground">
                      Keine Websites im gewählten Bereich.
                    </TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      </TabsContent>

      <!-- EVENTS (LIVE RING BUFFER) -->
      <TabsContent value="events" class="space-y-4">
        <Card>
          <CardHeader class="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <CardTitle>Ereignisse aus deinem Netz</CardTitle>
              <CardDescription>
                Live über SSE (`GET /agent/v0/events/stream`, PR #144) oder Poll-Fallback im In-Memory-Ringpuffer — keine Schreiblast auf `fleet.db`.
              </CardDescription>
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <NativeSelect v-model="eventOutcome" aria-label="Ergebnis filtern" class="w-40">
                <option value="">
                  Alle Ergebnisse
                </option>
                <option value="blocked">
                  Gestoppt
                </option>
                <option value="would_block">
                  Erkannt
                </option>
                <option value="passed">
                  Durchgelassen
                </option>
              </NativeSelect>
              <NativeSelect v-model="eventMinScore" aria-label="Mindest-Score" class="w-36">
                <option value="0">
                  Score ≥ 0
                </option>
                <option value="5">
                  Score ≥ 5
                </option>
                <option value="10">
                  Score ≥ 10
                </option>
              </NativeSelect>
              <Input v-model="eventSearch" type="search" placeholder="Website, Regel, Text …" class="sm:w-52" />
            </div>
          </CardHeader>
          <CardContent class="p-0">
            <div class="overflow-x-auto">
              <Table class="[&_th:first-child]:pl-6 [&_td:first-child]:pl-6 [&_th:last-child]:pr-6 [&_td:last-child]:pr-6">
                <TableHeader>
                  <TableRow>
                    <TableHead>Zeit</TableHead>
                    <TableHead>Gateway &amp; Website</TableHead>
                    <TableHead>Ergebnis</TableHead>
                    <TableHead>Score</TableHead>
                    <TableHead>Beschreibung</TableHead>
                    <TableHead>Quelle</TableHead>
                    <TableHead class="text-right" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <TableRow v-for="ev in events" :key="`${ev.gateway_id}:${ev.id}`">
                    <TableCell class="whitespace-nowrap font-mono text-xs text-muted-foreground">
                      {{ formatTime(ev.time) }}
                    </TableCell>
                    <TableCell class="text-xs">
                      <p class="font-medium">
                        {{ ev.site || '—' }}
                      </p>
                      <p class="font-mono text-muted-foreground">
                        {{ ev.gateway }} · {{ groupNameMap.get(ev.group_id) || ev.group_id }}
                      </p>
                    </TableCell>
                    <TableCell>
                      <StatusPill :tone="outcomePill(ev.outcome).tone" size="sm">
                        {{ outcomePill(ev.outcome).label }}
                      </StatusPill>
                    </TableCell>
                    <TableCell class="font-mono text-xs tabular-nums">
                      {{ ev.score }}
                    </TableCell>
                    <TableCell class="max-w-xs text-xs">
                      <p class="truncate font-medium">
                        {{ ev.summary || ev.type }}
                      </p>
                      <p v-if="ev.rule_id || ev.net_class" class="text-muted-foreground">
                        <span v-if="ev.rule_id">Regel {{ ev.rule_id }}</span>
                        <span v-if="ev.rule_id && ev.net_class"> · </span>
                        <span v-if="ev.net_class">{{ ev.net_class }}</span>
                      </p>
                    </TableCell>
                    <TableCell>
                      <StatusPill :tone="ev.source === 'sse' ? 'info' : 'neutral'" size="sm">
                        {{ ev.source === 'sse' ? 'SSE live' : 'Sync' }}
                      </StatusPill>
                    </TableCell>
                    <TableCell class="text-right">
                      <Button variant="outline" size="sm" @click="blockFromEvent(ev)">
                        In Gruppe sperren
                      </Button>
                    </TableCell>
                  </TableRow>
                  <TableRow v-if="events.length === 0">
                    <TableCell colspan="7" class="py-8 text-center text-sm text-muted-foreground">
                      Noch keine Ereignisse im gewählten Filter.
                    </TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      </TabsContent>

      <!-- GROUPS & GATEWAYS -->
      <TabsContent value="groups" class="space-y-4">
        <Card>
          <CardHeader class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Gateway-Gruppen</CardTitle>
              <CardDescription>Aktiver Modus pro Gruppe — skalierbar auch bei hunderten Gruppen.</CardDescription>
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <Input v-model="groupSearch" type="search" placeholder="Gruppen filtern …" class="sm:w-56" />
              <Button variant="outline" size="sm" @click="newGroupOpen = true">
                <Plus class="size-4" aria-hidden="true" />
                Neue Gruppe
              </Button>
            </div>
          </CardHeader>
          <CardContent class="p-0">
            <div class="overflow-x-auto">
              <Table class="[&_th:first-child]:pl-6 [&_td:first-child]:pl-6 [&_th:last-child]:pr-6 [&_td:last-child]:pr-6">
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
                  <TableRow v-for="g in filteredGroups" :key="g.id">
                    <TableCell>
                      <div class="font-semibold">
                        {{ g.name }}
                      </div>
                      <div v-if="g.description" class="text-xs text-muted-foreground">
                        {{ g.description }}
                      </div>
                    </TableCell>
                    <TableCell class="tabular-nums">
                      {{ (data?.gateways ?? []).filter(gw => gw.group_id === g.id).length }}
                    </TableCell>
                    <TableCell>
                      <StatusPill :tone="blockPropPill(g.block_propagation).tone" size="sm">
                        {{ blockPropPill(g.block_propagation).label }}
                      </StatusPill>
                    </TableCell>
                    <TableCell>
                      <StatusPill :tone="ruleRolloutPill(g.rule_rollout).tone" size="sm">
                        {{ ruleRolloutPill(g.rule_rollout).label }}
                      </StatusPill>
                    </TableCell>
                    <TableCell class="text-right">
                      <Button variant="outline" size="sm" @click="openGroupEdit(g)">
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
            <CardTitle>Angebundene Gateways ({{ data?.gateways.length ?? 0 }})</CardTitle>
            <CardDescription>Erreichbar über die vorhandene Gateway-Agent-API (z. B. SSH-Tunnel).</CardDescription>
          </CardHeader>
          <CardContent class="p-0">
            <div class="overflow-x-auto">
              <Table class="[&_th:first-child]:pl-6 [&_td:first-child]:pl-6 [&_th:last-child]:pr-6 [&_td:last-child]:pr-6">
                <TableHeader>
                  <TableRow>
                    <TableHead>Gateway</TableHead>
                    <TableHead>Endpoint</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Websites</TableHead>
                    <TableHead class="text-right" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <TableRow v-if="!data?.gateways.length">
                    <TableCell colspan="5" class="py-6 text-center text-muted-foreground">
                      Noch keine Gateways angebunden. Klicke oben auf „Gateway anbinden“.
                    </TableCell>
                  </TableRow>
                  <TableRow v-for="gw in data?.gateways ?? []" :key="gw.id">
                    <TableCell class="font-mono font-semibold">
                      {{ gw.name }}
                    </TableCell>
                    <TableCell class="font-mono text-xs text-muted-foreground">
                      {{ gw.endpoint }}
                    </TableCell>
                    <TableCell>
                      <StatusPill :tone="gw.status === 'ok' ? 'success' : gw.status === 'attention' ? 'warning' : 'danger'" size="sm">
                        {{ gw.status === 'ok' ? 'OK' : gw.status === 'attention' ? 'Bitte ansehen' : 'Nicht erreichbar' }}
                      </StatusPill>
                    </TableCell>
                    <TableCell class="tabular-nums">
                      {{ gw.websites?.length ?? 0 }}
                    </TableCell>
                    <TableCell class="text-right">
                      <Button variant="outline" size="sm" @click="syncGateway(gw.id)">
                        Sync
                      </Button>
                    </TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      </TabsContent>

      <!-- BLOCKS -->
      <TabsContent value="blocks" class="space-y-4">
        <Card>
          <CardHeader class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Adresse im eigenen Netz sperren</CardTitle>
              <CardDescription>Rollt per Agent-API (Scope fleet:blocks) auf die gewählten Gateways aus.</CardDescription>
            </div>
            <StatusPill tone="signal" size="sm">
              Gilt nur in deinem Gateway-Netzwerk
            </StatusPill>
          </CardHeader>
          <CardContent>
            <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-5 lg:items-end">
              <div class="space-y-1.5">
                <Label for="fleet-blk-ip">IP-Adresse</Label>
                <Input id="fleet-blk-ip" v-model="blkForm.ip" placeholder="198.51.100.42" class="font-mono" />
              </div>
              <div class="space-y-1.5">
                <Label for="fleet-blk-group">Ziel</Label>
                <NativeSelect id="fleet-blk-group" v-model="blkForm.group_id" class="w-full">
                  <option value="all">Alle eigenen Gateways</option>
                  <option v-for="g in data?.groups ?? []" :key="g.id" :value="g.id">Gruppe: {{ g.name }}</option>
                </NativeSelect>
              </div>
              <div class="space-y-1.5">
                <Label for="fleet-blk-ttl">Dauer</Label>
                <NativeSelect id="fleet-blk-ttl" v-model="blkForm.duration_s" class="w-full">
                  <option :value="3600">1 Stunde</option>
                  <option :value="86400">24 Stunden</option>
                  <option :value="604800">7 Tage (Hosting)</option>
                </NativeSelect>
              </div>
              <div class="space-y-1.5">
                <Label for="fleet-blk-reason">Grund</Label>
                <Input id="fleet-blk-reason" v-model="blkForm.reason" placeholder="Scanner-Welle" />
              </div>
              <Button variant="destructive" @click="createBlock">
                Sperren
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent class="p-0">
            <div class="overflow-x-auto">
              <Table class="[&_th:first-child]:pl-6 [&_td:first-child]:pl-6 [&_th:last-child]:pr-6 [&_td:last-child]:pr-6">
                <TableHeader>
                  <TableRow>
                    <TableHead>IP</TableHead>
                    <TableHead>Ziel</TableHead>
                    <TableHead>Grund</TableHead>
                    <TableHead>Herkunft</TableHead>
                    <TableHead class="text-right" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <TableRow v-if="!data?.blocks.length">
                    <TableCell colspan="5" class="py-6 text-center text-muted-foreground">
                      Keine aktiven Fleet-Sperren.
                    </TableCell>
                  </TableRow>
                  <TableRow v-for="b in data?.blocks ?? []" :key="b.id">
                    <TableCell class="font-mono font-semibold">
                      {{ b.ip }}
                    </TableCell>
                    <TableCell>{{ b.targets?.join(', ') || b.group_id || 'Alle' }}</TableCell>
                    <TableCell>{{ b.reason }}</TableCell>
                    <TableCell class="text-xs text-muted-foreground">
                      {{ b.origin_kind }}<template v-if="b.origin_gateway"> ({{ b.origin_gateway }})</template>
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
      </TabsContent>

      <!-- RULES -->
      <TabsContent value="rules" class="space-y-4">
        <Card>
          <CardHeader class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Eigene Fleet-Regeln (v{{ data?.rule_version ?? 0 }})</CardTitle>
              <CardDescription>SecLang-Subset-geprüfte Regeln nur für deine eigenen Gateways.</CardDescription>
            </div>
            <Button size="sm" @click="newRuleOpen = true">
              <Plus class="size-4" aria-hidden="true" />
              Neue Fleet-Regel
            </Button>
          </CardHeader>
          <CardContent class="p-0">
            <div class="overflow-x-auto">
              <Table class="[&_th:first-child]:pl-6 [&_td:first-child]:pl-6 [&_th:last-child]:pr-6 [&_td:last-child]:pr-6">
                <TableHeader>
                  <TableRow>
                    <TableHead>Regel</TableHead>
                    <TableHead>Zielgruppe</TableHead>
                    <TableHead>Wirkung</TableHead>
                    <TableHead>Version</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <TableRow v-if="!data?.rules.length">
                    <TableCell colspan="4" class="py-6 text-center text-muted-foreground">
                      Noch keine eigenen Fleet-Regeln angelegt.
                    </TableCell>
                  </TableRow>
                  <TableRow v-for="r in data?.rules ?? []" :key="r.id">
                    <TableCell><span class="font-mono font-semibold">{{ r.id }}</span> · {{ r.name }}</TableCell>
                    <TableCell>{{ r.group_id }}</TableCell>
                    <TableCell>
                      <StatusPill :tone="r.action === 'block' ? 'danger' : 'info'" size="sm">
                        {{ r.action === 'block' ? 'Sperren' : 'Erkennen' }}
                      </StatusPill>
                    </TableCell>
                    <TableCell class="tabular-nums">
                      v{{ r.version }}
                    </TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      </TabsContent>
    </Tabs>

    <!-- DIALOG: Attach Gateway -->
    <Dialog v-model:open="attachOpen">
      <DialogContent class="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Headless-Gateway anbinden</DialogTitle>
          <DialogDescription>Erstelle auf dem Gateway-Host einen Token mit Scope fleet:blocks und trage hier den Tunnel-Endpoint ein.</DialogDescription>
        </DialogHeader>
        <div class="space-y-3 py-2">
          <div class="space-y-1.5">
            <Label for="gw-name">Name</Label>
            <Input id="gw-name" v-model="gwForm.name" placeholder="wp-nord-01" />
          </div>
          <div class="space-y-1.5">
            <Label for="gw-ep">Agent-API Endpoint (z. B. SSH-Tunnel)</Label>
            <Input id="gw-ep" v-model="gwForm.endpoint" placeholder="http://127.0.0.1:18789" class="font-mono" />
          </div>
          <div class="space-y-1.5">
            <Label for="gw-tok">Bearer-Token (Scope fleet:blocks)</Label>
            <Input id="gw-tok" v-model="gwForm.token" type="password" placeholder="sat1_…" class="font-mono" />
          </div>
          <div class="space-y-1.5">
            <Label for="gw-grp">Gruppe</Label>
            <NativeSelect id="gw-grp" v-model="gwForm.group_id" class="w-full">
              <option v-for="g in data?.groups ?? []" :key="g.id" :value="g.id">{{ g.name }}</option>
            </NativeSelect>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" @click="attachOpen = false">
            Abbrechen
          </Button>
          <Button @click="saveGateway">
            Speichern
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <!-- DIALOG: Edit Group -->
    <Dialog v-model:open="groupEditOpen">
      <DialogContent class="sm:max-w-lg">
        <DialogHeader v-if="editingGroup">
          <DialogTitle>Gruppe: {{ editingGroup.name }}</DialogTitle>
          <DialogDescription>Modi gelten ausschließlich für Gateways dieser Gruppe im eigenen Netz.</DialogDescription>
        </DialogHeader>
        <div v-if="editingGroup" class="space-y-4 py-2">
          <div class="space-y-3 rounded-xl border bg-muted/50 p-4">
            <div class="space-y-1.5">
              <Label>Sperr-Weitergabe</Label>
              <SegmentedControl v-model="editingGroup.block_propagation" :options="blockPropOptions" label="Sperr-Weitergabe" />
            </div>
            <div class="space-y-1.5 border-t pt-3">
              <Label>Regel-Rollout (Fleet)</Label>
              <SegmentedControl v-model="editingGroup.rule_rollout" :options="ruleRolloutOptions" label="Regel-Rollout" />
            </div>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" @click="groupEditOpen = false">
            Abbrechen
          </Button>
          <Button @click="saveEditingGroup">
            Speichern
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <!-- DIALOG: New Group -->
    <Dialog v-model:open="newGroupOpen">
      <DialogContent class="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Neue Gateway-Gruppe</DialogTitle>
        </DialogHeader>
        <div class="space-y-3 py-2">
          <div class="space-y-1.5">
            <Label for="ng-name">Name</Label>
            <Input id="ng-name" v-model="grpForm.name" placeholder="z. B. WordPress-Kunden" />
          </div>
          <div class="space-y-1.5">
            <Label for="ng-desc">Beschreibung</Label>
            <Input id="ng-desc" v-model="grpForm.description" placeholder="Optional" />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" @click="newGroupOpen = false">
            Abbrechen
          </Button>
          <Button @click="createGroup">
            Anlegen
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <!-- DIALOG: New Fleet Rule -->
    <Dialog v-model:open="newRuleOpen">
      <DialogContent class="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Neue Fleet-Regel anlegen</DialogTitle>
          <DialogDescription>Wird serverseitig gegen contract/seclang geprüft und bleibt im eigenen Netz.</DialogDescription>
        </DialogHeader>
        <div class="space-y-3 py-2">
          <div class="space-y-1.5">
            <Label for="fr-name">Name</Label>
            <Input id="fr-name" v-model="ruleForm.name" placeholder="XML-RPC Multicall blockieren" />
          </div>
          <div class="grid gap-3 sm:grid-cols-2">
            <div class="space-y-1.5">
              <Label for="fr-grp">Zielgruppe</Label>
              <NativeSelect id="fr-grp" v-model="ruleForm.group_id" class="w-full">
                <option value="all">Alle eigenen Gateways</option>
                <option v-for="g in data?.groups ?? []" :key="g.id" :value="g.id">{{ g.name }}</option>
              </NativeSelect>
            </div>
            <div class="space-y-1.5">
              <Label for="fr-act">Wirkung</Label>
              <NativeSelect id="fr-act" v-model="ruleForm.action" class="w-full">
                <option value="detect">Erkennen</option>
                <option value="block">Sperren</option>
              </NativeSelect>
            </div>
          </div>
          <div class="space-y-1.5">
            <Label for="fr-sec">SecLang-Regel</Label>
            <Textarea id="fr-sec" v-model="ruleForm.seclang" rows="4" class="font-mono text-xs" />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" @click="newRuleOpen = false">
            Abbrechen
          </Button>
          <Button @click="createRule">
            Prüfen &amp; speichern
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>
