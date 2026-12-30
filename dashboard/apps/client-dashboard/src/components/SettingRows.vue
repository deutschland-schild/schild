<script setup lang="ts">
import type { SettingRow } from '@/lib/settings-introspection'

/** Settings with their values, one line per gateway or one for all. */
defineProps<{ rows: SettingRow[] }>()
</script>

<template>
  <ul class="divide-y text-sm">
    <li v-for="r in rows" :key="r.key" class="grid gap-x-4 gap-y-1 px-4 py-2 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]" data-testid="setting-row" :data-setting="r.label">
      <span class="font-mono text-xs break-all md:pt-0.5">{{ r.label }}</span>
      <div class="min-w-0 space-y-0.5">
        <p v-for="v in r.values" :key="v.gateways + v.source" class="flex flex-wrap items-baseline gap-x-3">
          <span v-if="v.gateways" class="min-w-24 font-medium">{{ v.gateways }}</span>
          <span :class="v.plain ? 'text-muted-foreground' : 'min-w-0 font-mono text-xs break-all'">{{ v.text }}</span>
          <span v-if="v.source" class="text-xs text-muted-foreground">{{ v.source }}</span>
        </p>
        <p v-if="r.note" class="text-xs text-muted-foreground">
          {{ r.note }}
        </p>
      </div>
    </li>
  </ul>
</template>
