<script setup lang="ts">
import type { HostDetail, HostFinding, Severity } from '@/api/hosts'
import {
  Button,
  Card,
  CardContent,
  EmptyState,
  Input,
  NativeSelect,
  NativeSelectOption,
  PageHeader,
  Skeleton,
  StatusDot,
  StatusPill,
  Tag,
  toast,
} from '@schild/ui'
import { ClipboardCheck } from '@lucide/vue'
import { useQueries } from '@tanstack/vue-query'
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { api, errorMessage } from '@/api/client'
import { useGroupStatus } from '@/api/group'
import { hostKeys, useAcceptFinding, useHosts, useReopenFinding } from '@/api/hosts'
import { gateways, nodeView } from '@/lib/group'
import { acceptedInForce, findingKey, SEVERITY } from '@/lib/hosts'
import { serverPath } from '@/lib/nav'
import { plural } from '@/lib/summary'
import { unwrap } from '@schild/app-kit'

/**
 * Central Server-Check view for a cluster (/cluster/checks, MVP-38, D111):
 * shows open and accepted findings across all cluster gateways in one filterable
 * list with direct accept/reopen actions that replicate across the mesh.
 */
const groupQ = useGroupStatus()
const hostsQ = useHosts()
const acceptMut = useAcceptFinding()
const reopenMut = useReopenFinding()

const nodes = computed(() => groupQ.data.value?.mode === 'group' ? gateways(groupQ.data.value) : [])
const hostEntries = computed(() => nodes.value.map(m => ({
  member: m,
  hostId: m.state === 'self' ? 'local' : m.id,
  name: m.name,
  isSelf: m.state === 'self',
  away: m.state === 'unreachable' || m.state === 'no_contact',
  view: nodeView(m),
})))

const detailQueries = useQueries({
  queries: computed(() => hostEntries.value.map(e => ({
    queryKey: hostKeys.host(e.hostId),
    queryFn: () => unwrap(api.GET('/hosts/{host_id}', { params: { path: { host_id: e.hostId } } })),
    staleTime: 30_000,
    retry: false,
  }))),
})

interface ClusterFindingRow {
  key: string
  hostId: string
  nodeName: string
  isSelf: boolean
  away: boolean
  finding: HostFinding
  accepted: boolean
  note?: string | null
  to: string
}

const SEV_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

const rows = computed<ClusterFindingRow[]>(() => {
  const out: ClusterFindingRow[] = []
  hostEntries.value.forEach((entry, idx) => {
    const detail = detailQueries.value[idx]?.data as HostDetail | undefined
    const report = detail?.report
    if (!report) return
    const inForce = acceptedInForce(report, detail.accepted)
    const noteByKey = new Map(detail.accepted.map(a => [findingKey(a), a.note]))
    for (const f of report.findings) {
      if (f.status !== 'finding' || f.severity === 'info') continue
      const fk = findingKey(f)
      const acc = inForce.has(fk)
      out.push({
        key: `${entry.hostId}:${fk}`,
        hostId: entry.hostId,
        nodeName: entry.name,
        isSelf: entry.isSelf,
        away: entry.away,
        finding: f,
        accepted: acc,
        note: noteByKey.get(fk),
        to: serverPath(entry.isSelf ? 'local' : entry.name, 'check'),
      })
    }
  })
  return out.sort((a, b) => Number(a.accepted) - Number(b.accepted) || SEV_ORDER[a.finding.severity] - SEV_ORDER[b.finding.severity] || a.nodeName.localeCompare(b.nodeName))
})

const serverFilter = ref('all')
const statusFilter = ref<'open' | 'accepted' | 'all'>('open')
const severityFilter = ref<'all' | Severity>('all')
const query = ref('')

const openTotal = computed(() => rows.value.filter(r => !r.accepted).length)
const acceptedTotal = computed(() => rows.value.filter(r => r.accepted).length)

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  return rows.value.filter((r) => {
    if (serverFilter.value !== 'all' && r.nodeName !== serverFilter.value) return false
    if (statusFilter.value === 'open' && r.accepted) return false
    if (statusFilter.value === 'accepted' && !r.accepted) return false
    if (severityFilter.value !== 'all' && r.finding.severity !== severityFilter.value) return false
    if (q) {
      const hay = [r.finding.title, r.finding.id, r.finding.area, r.finding.subject ?? '', r.nodeName, r.note ?? ''].join(' ').toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

const busyKey = ref<string | null>(null)

async function acceptRow(r: ClusterFindingRow) {
  busyKey.value = r.key
  try {
    await acceptMut.mutateAsync({ host: r.hostId, id: r.finding.id, subject: r.finding.subject ?? null })
    toast.success(`Befund auf ${r.nodeName} akzeptiert`, {
      description: r.away
        ? `Der Cluster merkt sich die Entscheidung und übernimmt sie auf ${r.nodeName}, sobald der Server wieder erreichbar ist.`
        : 'Die Entscheidung wird im Cluster verteilt.',
    })
  }
  catch (err) {
    toast.error('Befund ließ sich nicht akzeptieren', { description: errorMessage(err) })
  }
  finally {
    busyKey.value = null
  }
}

async function reopenRow(r: ClusterFindingRow) {
  busyKey.value = r.key
  try {
    await reopenMut.mutateAsync({ host: r.hostId, id: r.finding.id, subject: r.finding.subject ?? null })
    toast(`Befund auf ${r.nodeName} wieder geöffnet`)
  }
  catch (err) {
    toast.error('Befund ließ sich nicht wieder öffnen', { description: errorMessage(err) })
  }
  finally {
    busyKey.value = null
  }
}

const loading = computed(() => (groupQ.isPending.value || hostsQ.isPending.value) && !rows.value.length)
</script>

<template>
  <div data-testid="cluster-checks-page">
    <PageHeader
      title="Server-Checks im Cluster"
      description="Alle offenen und akzeptierten Befunde der Cluster-Gateways an einem Ort. Entscheidungen gelten im ganzen Cluster."
    >
      <template #meta>
        <StatusPill :tone="openTotal > 0 ? 'warning' : 'success'" size="sm" data-testid="cluster-checks-total">
          {{ openTotal ? plural(openTotal, 'offener Befund', 'offene Befunde') : 'Keine offenen Befunde' }}
        </StatusPill>
        <span v-if="acceptedTotal" class="text-sm text-muted-foreground">{{ acceptedTotal }} akzeptiert</span>
      </template>
    </PageHeader>

    <div class="mb-4 flex flex-wrap items-center gap-2">
      <Input
        v-model="query"
        type="search"
        placeholder="Befund, Bereich oder Server suchen …"
        class="w-full sm:w-64"
        data-testid="cluster-checks-search"
      />
      <NativeSelect v-model="serverFilter" class="h-9 text-sm" aria-label="Server filtern" data-testid="cluster-checks-server">
        <NativeSelectOption value="all">
          Alle Server ({{ hostEntries.length }})
        </NativeSelectOption>
        <NativeSelectOption v-for="e in hostEntries" :key="e.hostId" :value="e.name">
          {{ e.name }}{{ e.isSelf ? ' (dieser Server)' : e.away ? ' (nicht erreichbar)' : '' }}
        </NativeSelectOption>
      </NativeSelect>
      <NativeSelect v-model="statusFilter" class="h-9 text-sm" aria-label="Status filtern" data-testid="cluster-checks-status">
        <NativeSelectOption value="open">
          Offen ({{ openTotal }})
        </NativeSelectOption>
        <NativeSelectOption value="accepted">
          Akzeptiert ({{ acceptedTotal }})
        </NativeSelectOption>
        <NativeSelectOption value="all">
          Alle ({{ rows.length }})
        </NativeSelectOption>
      </NativeSelect>
      <NativeSelect v-model="severityFilter" class="h-9 text-sm" aria-label="Schweregrad filtern" data-testid="cluster-checks-severity">
        <NativeSelectOption value="all">
          Alle Stufen
        </NativeSelectOption>
        <NativeSelectOption value="critical">
          Kritisch
        </NativeSelectOption>
        <NativeSelectOption value="high">
          Hoch
        </NativeSelectOption>
        <NativeSelectOption value="medium">
          Mittel
        </NativeSelectOption>
        <NativeSelectOption value="low">
          Niedrig
        </NativeSelectOption>
      </NativeSelect>
    </div>

    <div v-if="loading" class="space-y-3">
      <Skeleton v-for="i in 4" :key="i" class="h-20 w-full" />
    </div>

    <EmptyState
      v-else-if="!filtered.length"
      :icon="ClipboardCheck"
      :title="openTotal === 0 && statusFilter === 'open' ? 'Keine offenen Befunde im Cluster' : 'Kein Befund passt zum Filter'"
      :description="openTotal === 0 && statusFilter === 'open'
        ? 'Auf keinem der bekannten Cluster-Gateways gibt es gerade offene Server-Check-Befunde.'
        : 'Ändere Server, Status oder Suchbegriff, um andere Befunde zu sehen.'"
    />

    <div v-else class="space-y-2.5" data-testid="cluster-checks-list">
      <Card v-for="r in filtered" :key="r.key" data-testid="cluster-check-row">
        <CardContent class="flex flex-wrap items-start justify-between gap-3 py-3.5 text-sm">
          <div class="min-w-0 flex-1 space-y-1">
            <div class="flex flex-wrap items-center gap-2">
              <StatusPill :tone="r.accepted ? 'neutral' : SEVERITY[r.finding.severity].tone" size="sm">
                {{ r.accepted ? 'Akzeptiert' : SEVERITY[r.finding.severity].label }}
              </StatusPill>
              <span class="font-medium">{{ r.finding.title }}</span>
            </div>
            <div class="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-muted-foreground">
              <RouterLink :to="r.to" class="inline-flex items-center gap-1.5 font-medium text-foreground hover:underline">
                <StatusDot :tone="r.away ? 'danger' : 'success'" />
                {{ r.nodeName }}
              </RouterLink>
              <Tag v-if="r.isSelf">
                dieser Server
              </Tag>
              <Tag v-else-if="r.away">
                nicht erreichbar · letzter Stand
              </Tag>
              <span>{{ r.finding.id }}</span>
              <span v-if="r.finding.subject" class="font-mono">{{ r.finding.subject }}</span>
              <span v-if="r.note">Notiz: „{{ r.note }}“</span>
            </div>
          </div>
          <div class="flex shrink-0 items-center gap-2">
            <Button as-child size="sm" variant="ghost">
              <RouterLink :to="r.to">
                Details
              </RouterLink>
            </Button>
            <Button
              v-if="!r.accepted"
              size="sm"
              variant="outline"
              :disabled="busyKey === r.key"
              data-testid="cluster-check-accept"
              @click="acceptRow(r)"
            >
              Akzeptieren
            </Button>
            <Button
              v-else
              size="sm"
              variant="outline"
              :disabled="busyKey === r.key"
              data-testid="cluster-check-reopen"
              @click="reopenRow(r)"
            >
              Wieder öffnen
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  </div>
</template>
