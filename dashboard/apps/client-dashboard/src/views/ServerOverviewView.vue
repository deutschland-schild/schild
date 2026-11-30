<script setup lang="ts">
import { Card, CardContent, CardDescription, CardHeader, CardTitle, RelativeTime } from '@schild/ui'
import { computed } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { useGroupStatus } from '@/api/group'
import { useHosts } from '@/api/hosts'
import { useOverview } from '@/api/queries'
import GroupCard from '@/components/GroupCard.vue'
import GroupNodeCard from '@/components/GroupNodeCard.vue'
import NowSection from '@/components/monitoring/NowSection.vue'
import ServerHeader from '@/components/ServerHeader.vue'
import { gateways, nodeView } from '@/lib/group'
import { openCount } from '@/lib/hosts'
import { serverPath } from '@/lib/nav'
import { plural } from '@/lib/summary'

/**
 * Server overview (/server or /server/:node): for this server, "Gerade jetzt" + GroupCard;
 * for another cluster gateway, its vitals, sync state and Server-Check summary from the mesh.
 */
const route = useRoute()
const groupQ = useGroupStatus()
const hostsQ = useHosts()
const overview = useOverview()
const o = computed(() => overview.data.value)

const paramNode = computed(() => typeof route.params.node === 'string' ? route.params.node : '')
const peer = computed(() => {
  if (!paramNode.value || groupQ.data.value?.mode !== 'group') return undefined
  return gateways(groupQ.data.value).find(m => m.name === paramNode.value || m.id === paramNode.value)
})
const peerView = computed(() => peer.value ? nodeView(peer.value) : undefined)
const peerAway = computed(() => peer.value?.state === 'unreachable' || peer.value?.state === 'no_contact')
const peerLastContact = computed(() => peer.value ? [peer.value.last_out, peer.value.last_in].filter(Boolean).sort().at(-1) : undefined)
const peerHost = computed(() => peer.value ? hostsQ.data.value?.items.find(h => h.id === peer.value!.id) : undefined)
const peerFindings = computed(() => peerHost.value ? openCount(peerHost.value.counts) : undefined)
</script>

<template>
  <div v-if="peer && peerView">
    <ServerHeader
      :title="peer.name"
      :status="{ tone: peerView.tone, label: peerView.label }"
      :description="peerAway
        ? 'Letzter bekannter Stand dieses Cluster-Servers. Alle Werte stammen aus der letzten Meldung im Mesh.'
        : 'Zustand, Auslastung und Server-Check dieses Cluster-Servers aus dem Mesh.'"
    />
    <p v-if="peerAway" class="mb-4 rounded-lg border border-status-warning/40 bg-status-warning-subtle px-4 py-3 text-sm" role="note" data-testid="peer-offline-banner">
      <strong>{{ peer.name }} ist von hier gerade nicht erreichbar.</strong>
      <template v-if="peerLastContact">
        Letzter Kontakt <RelativeTime :value="peerLastContact" />. Du siehst den letzten bekannten Stand.
      </template>
    </p>
    <div class="grid gap-4 lg:grid-cols-2">
      <GroupNodeCard :member="peer" :config-version="groupQ.data.value?.config?.version" :findings-count="peerFindings" />
      <Card>
        <CardHeader>
          <CardTitle>Server-Check</CardTitle>
          <CardDescription>Letzter über das Mesh verteilter Bericht von {{ peer.name }}.</CardDescription>
        </CardHeader>
        <CardContent class="space-y-3 text-sm">
          <p v-if="peerFindings !== undefined">
            <strong class="text-lg font-semibold tabular-nums">{{ peerFindings }}</strong>
            <span class="ml-1.5 text-muted-foreground">{{ peerFindings === 1 ? 'offener Befund' : 'offene Befunde' }}</span>
          </p>
          <p v-else class="text-muted-foreground">
            Noch kein Server-Check-Bericht von {{ peer.name }} im Cluster angekommen.
          </p>
          <p class="text-xs text-muted-foreground">
            Befunde kannst du direkt im Server-Check hinnehmen oder wieder öffnen – die Entscheidung gilt im ganzen Cluster.
          </p>
          <RouterLink :to="serverPath(peer.name, 'check')" class="inline-block text-sm font-medium text-primary hover:underline">
            Zum Server-Check von {{ peer.name }} ({{ peerFindings ? plural(peerFindings, 'Befund', 'Befunde') : 'öffnen' }}) →
          </RouterLink>
        </CardContent>
      </Card>
    </div>
  </div>
  <div v-else>
    <ServerHeader description="Was dieser Server gerade tut und was du dir ansehen solltest." />
    <NowSection :overview="o" />
    <GroupCard class="mt-6" />
  </div>
</template>
