<script setup lang="ts">
import type { SettingLine } from '@/lib/caddyfile-settings'
import { computed } from 'vue'

/** What one line of the Caddyfile does, what applies and where to change it. */
const props = defineProps<{ line: SettingLine }>()

const change = computed(() => props.line.source === 'caddyfile'
  ? 'Steht im Caddyfile und lässt sich nur dort ändern.'
  : props.line.source === 'dashboard'
    ? 'Im Dashboard geändert. Eine Zeile im Caddyfile hätte Vorrang.'
    : props.line.row?.dashboard ? 'Änderst du im Dashboard oder im Caddyfile.' : 'Änderst du im Caddyfile.')
</script>

<template>
  <div class="space-y-3 text-sm" data-testid="setting-detail">
    <p class="font-mono font-semibold [overflow-wrap:anywhere]">
      {{ line.path }}
    </p>
    <p v-if="line.row">
      <template v-for="(t, i) in line.row.meaning" :key="i">
        <code v-if="t.code" class="rounded bg-muted px-1 text-xs">{{ t.text }}</code><template v-else>{{ t.text }}</template>
      </template>
    </p>
    <p v-if="line.weaker" class="rounded-lg bg-status-warning-subtle px-3 py-2">
      Damit sperrt Schild weniger als ab Werk.
    </p>
    <p v-if="line.state === 'changed'" class="[overflow-wrap:anywhere]" data-testid="setting-standard">
      Ab Werk: <code class="rounded bg-muted px-1 text-xs">{{ line.standard || 'nicht gesetzt' }}</code>
    </p>
    <p v-if="line.row" class="text-muted-foreground [overflow-wrap:anywhere]">
      Möglich:
      <template v-for="(t, i) in line.row.values" :key="i">
        <code v-if="t.code" class="rounded bg-muted px-1 text-xs">{{ t.text }}</code><template v-else>{{ t.text }}</template>
      </template>
    </p>
    <p class="text-muted-foreground">
      {{ change }} <template v-if="line.row && !line.row.dashboard">{{ line.row.applies }}</template>
    </p>
  </div>
</template>
