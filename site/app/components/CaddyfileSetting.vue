<script setup lang="ts">
import type { CaddyfileLine, SettingRow } from '~/utils/caddyfileReference'

// What one line of CaddyfileReference.vue does.
const props = defineProps<{ line: CaddyfileLine, row: SettingRow, snippet: string, copied: boolean }>()
defineEmits<{ copy: [] }>()

const standard = computed(() => props.line.off ? 'nicht gesetzt' : props.line.value || 'an')
</script>

<template>
  <div class="text-[15px] leading-relaxed text-ink">
    <p class="font-mono text-base font-semibold [overflow-wrap:anywhere]">{{ line.path === 'website.schild' ? 'schild' : line.path }}</p>
    <p class="mt-2"><template v-for="(t, i) in row.meaning" :key="i"><code v-if="t.code" class="code">{{ t.text }}</code><template v-else>{{ t.text }}</template></template></p>
    <dl class="mt-4 grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-2">
      <dt class="text-slate">Werte</dt>
      <dd><template v-for="(t, i) in row.values" :key="i"><code v-if="t.code" class="code">{{ t.text }}</code><template v-else>{{ t.text }}</template></template></dd>
      <template v-if="line.value || !line.opens">
        <dt class="text-slate">Ab Werk</dt>
        <dd class="[overflow-wrap:anywhere]">{{ standard }}</dd>
      </template>
      <dt class="text-slate">Dashboard</dt>
      <dd>{{ row.dashboard ? 'änderbar, solange die Zeile im Caddyfile fehlt' : 'dort nicht änderbar' }}</dd>
    </dl>
    <p class="mt-4">{{ row.applies }} <a :href="`#${row.section}`" class="font-semibold text-link hover:underline">Mehr zu diesem Block</a></p>
    <div v-if="snippet" class="codeblock mt-4">
      <div class="codeblock-title flex items-center justify-between gap-3">
        <span>So steht es im Caddyfile</span>
        <button type="button" class="rounded-md border border-line bg-white px-2 py-0.5 text-[11px] font-semibold text-ink" @click="$emit('copy')">{{ copied ? 'Kopiert' : 'Kopieren' }}</button>
      </div>
      <pre class="[tab-size:2]">{{ snippet }}</pre>
    </div>
  </div>
</template>
