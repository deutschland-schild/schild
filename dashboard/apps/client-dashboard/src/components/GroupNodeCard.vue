<script setup lang="ts">
import type { GroupMember } from '@/api/group'
import { Button, Card, CardContent, cn, formatDecimal, formatMs, formatNumber, formatPercent, RelativeTime, StatusDot, StatusPill, Tag } from '@schild/ui'
import { computed, useId } from 'vue'
import { RouterLink } from 'vue-router'
import { CLOCK_SKEW_HINT_MS, clockText, CONFIG_SELF, CONFIG_STATE, configTitle, loadTone, nodeView, shortVersion, stateText } from '@/lib/group'
import { serverPath } from '@/lib/nav'

/**
 * One gateway of the group (MVP-27 / MVP-38) on the page "Cluster": whether it takes traffic, what it serves,
 * how loaded it is and how many open Server-Check findings it has, with direct links to its server pages.
 */
const props = defineProps<{ member: GroupMember, configVersion?: string, findingsCount?: number, hideLinks?: boolean }>()
const m = computed(() => props.member)
const view = computed(() => nodeView(m.value))
const v = computed(() => m.value.state === 'unreachable' || m.value.state === 'no_contact' ? undefined : m.value.vitals)
const self = computed(() => m.value.state === 'self')
const baseNode = computed(() => self.value ? 'local' : m.value.name)
const lastContact = computed(() => [m.value.last_out, m.value.last_in].filter(Boolean).sort().at(-1))
const meters = computed(() => [
  { key: 'cpu', label: 'CPU', ratio: v.value?.cpu_usage },
  { key: 'memory', label: 'Arbeitsspeicher', ratio: v.value?.memory_used_ratio },
  { key: 'disk', label: 'Festplatte', ratio: v.value?.disk_used_ratio },
])
/** Unique per instance: the same member may be shown twice, in its card and in the sheet. */
const uid = useId()
const barClass = { success: 'bg-status-success', warning: 'bg-status-warning', danger: 'bg-status-danger' } as Record<string, string>
</script>

<template>
  <Card class="min-w-0" data-testid="group-node" :data-name="m.name" :data-state="m.state" :data-service="v?.service ?? ''">
    <CardContent class="space-y-4 text-sm">
      <header class="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
        <div class="min-w-0">
          <h3 class="flex flex-wrap items-center gap-2 text-base font-semibold">
            <StatusDot :tone="view.tone" />
            <span class="break-all">{{ m.name }}</span>
            <Tag v-if="self" data-testid="group-node-self">
              dieser Server
            </Tag>
          </h3>
          <p class="mt-0.5 font-mono text-xs text-muted-foreground">
            {{ m.address }}
          </p>
        </div>
        <StatusPill :tone="view.tone" size="sm" :title="view.text" data-testid="group-node-service">
          {{ view.label }}
        </StatusPill>
      </header>

      <template v-if="v">
        <div class="flex flex-wrap items-end gap-x-6 gap-y-2">
          <p>
            <span class="text-3xl font-semibold tabular-nums" data-testid="group-node-rps">{{ formatDecimal(v.requests_per_s) }}</span>
            <span class="ml-1.5 text-muted-foreground">Anfragen pro Sekunde</span>
          </p>
          <dl class="flex gap-x-5 text-xs text-muted-foreground">
            <div>
              <dt>gestoppt</dt>
              <dd class="text-sm text-foreground tabular-nums">
                {{ formatPercent(v.stopped_share) }}
              </dd>
            </div>
            <div>
              <dt>Antwortzeit (95 %)</dt>
              <dd class="text-sm text-foreground tabular-nums">
                {{ formatMs(v.latency_p95_ms) }}
              </dd>
            </div>
          </dl>
        </div>

        <ul class="space-y-2">
          <li v-for="b in meters" :key="b.key" class="grid grid-cols-[7.5rem_1fr_3rem] items-center gap-x-3" :data-testid="`group-node-${b.key}`">
            <span :id="`${uid}-${b.key}`" class="text-xs text-muted-foreground">{{ b.label }}</span>
            <span
              class="h-1.5 overflow-hidden rounded-full bg-muted" role="meter" :aria-labelledby="`${uid}-${b.key}`"
              aria-valuemin="0" aria-valuemax="100" :aria-valuenow="b.ratio == null ? undefined : Math.round(b.ratio * 100)"
              :aria-valuetext="b.ratio == null ? 'nicht sichtbar' : formatPercent(b.ratio)"
            >
              <span v-if="b.ratio != null" :class="cn('block h-full rounded-full', barClass[loadTone(b.ratio)])" :style="{ width: `${Math.max(2, Math.round(b.ratio * 100))}%` }" />
            </span>
            <span class="text-right text-xs tabular-nums">{{ b.ratio == null ? '–' : formatPercent(b.ratio) }}</span>
          </li>
        </ul>
      </template>
      <p v-else class="text-muted-foreground" data-testid="group-node-note">
        {{ view.text }}
      </p>
      <p v-if="m.error" class="rounded-lg border border-status-warning/30 bg-status-warning-subtle px-3 py-2 text-xs break-words" role="note">
        {{ m.error }}
      </p>

      <dl class="grid grid-cols-2 gap-x-4 gap-y-2 border-t pt-3 text-xs">
        <div v-if="v?.started_at">
          <dt class="text-muted-foreground">
            Gestartet
          </dt>
          <dd><RelativeTime :value="v.started_at" /></dd>
        </div>
        <div v-if="!self">
          <dt class="text-muted-foreground">
            Letzter Kontakt
          </dt>
          <dd>
            <RelativeTime v-if="lastContact" :value="lastContact" />
            <template v-else>
              noch keiner
            </template>
          </dd>
        </div>
        <div v-if="!self">
          <dt class="text-muted-foreground">
            Rückstand
          </dt>
          <dd class="tabular-nums">
            {{ m.behind === undefined ? '–' : m.behind === 0 ? 'keiner' : `${formatNumber(m.behind)} Änderungen` }}
          </dd>
        </div>
        <div>
          <dt class="text-muted-foreground">
            Version
          </dt>
          <dd>{{ shortVersion(m.version) || 'unbekannt' }}</dd>
        </div>
        <div v-if="clockText(m.clock_skew_ms)" data-testid="group-node-clock">
          <dt class="text-muted-foreground">
            Uhr
          </dt>
          <dd :class="Math.abs(m.clock_skew_ms ?? 0) >= CLOCK_SKEW_HINT_MS ? 'font-medium' : ''">
            {{ clockText(m.clock_skew_ms) }}
          </dd>
        </div>
        <div v-if="stateText(m.shared_state).text" data-testid="group-node-state" :data-differs="stateText(m.shared_state).differs">
          <dt class="text-muted-foreground" title="Sperren, Einstellungen, Freigaben und Logins im Vergleich mit diesem Server">
            Stand
          </dt>
          <dd :class="stateText(m.shared_state).differs ? 'font-medium' : ''">
            {{ stateText(m.shared_state).text }}
          </dd>
        </div>
        <div :data-config="m.config ?? ''" data-testid="group-node-config">
          <dt class="text-muted-foreground">
            Konfiguration
          </dt>
          <dd :class="m.config === 'differs' ? 'font-medium' : ''" :title="self ? configTitle(configVersion) : undefined">
            {{ self ? CONFIG_SELF : CONFIG_STATE[m.config ?? 'unknown'] }}
          </dd>
        </div>
        <div v-if="m.modules_missing?.length" data-testid="group-node-modules">
          <dt class="text-muted-foreground" title="Module, die ein anderer Server mit derselben Version hat">
            Fehlende Module
          </dt>
          <dd class="font-medium">
            {{ m.modules_missing.join(', ') }}
          </dd>
        </div>
        <div v-if="findingsCount !== undefined" data-testid="group-node-findings">
          <dt class="text-muted-foreground">
            Server-Check
          </dt>
          <dd :class="findingsCount > 0 ? 'font-medium' : ''">
            {{ findingsCount === 0 ? 'keine offenen Befunde' : findingsCount === 1 ? '1 offener Befund' : `${formatNumber(findingsCount)} offene Befunde` }}
          </dd>
        </div>
      </dl>

      <div v-if="!hideLinks" class="flex flex-wrap gap-2 border-t pt-3">
        <Button as-child size="sm" variant="outline">
          <RouterLink :to="serverPath(baseNode)">
            Überblick
          </RouterLink>
        </Button>
        <Button as-child size="sm" variant="outline">
          <RouterLink :to="serverPath(baseNode, 'load')">
            Auslastung
          </RouterLink>
        </Button>
        <Button as-child size="sm" :variant="(findingsCount ?? 0) > 0 ? 'default' : 'outline'">
          <RouterLink :to="serverPath(baseNode, 'check')">
            Server-Check<template v-if="findingsCount"> ({{ findingsCount }})</template>
          </RouterLink>
        </Button>
      </div>
    </CardContent>
  </Card>
</template>
