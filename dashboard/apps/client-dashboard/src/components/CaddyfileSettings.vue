<script setup lang="ts">
import type { SegmentOption } from '@schild/ui'
import type { IntrospectedSetting } from '@/api/settings-introspection'
import type { SettingLine } from '@/lib/caddyfile-settings'
import { formatNumber, Input, SegmentedControl } from '@schild/ui'
import { computed, ref } from 'vue'
import SettingLineDetail from '@/components/SettingLineDetail.vue'
import { matches, settingLines, withBlocks } from '@/lib/caddyfile-settings'

/** The settings of one gateway as its Caddyfile, what differs from the values ab Werk first. A click explains a line. */
const props = defineProps<{ settings: IntrospectedSetting[], gateway: string }>()

type Shown = 'changed' | 'all'
const shown = ref<Shown>('changed')
const search = ref('')
const selected = ref('')

const lines = computed(() => settingLines(props.settings, props.gateway))
const changed = computed(() => lines.value.filter(l => l.state === 'changed'))
const weaker = computed(() => lines.value.filter(l => l.weaker))
const options = computed<SegmentOption<Shown>[]>(() => [
  { value: 'changed', label: `Geändert (${formatNumber(changed.value.length)})`, testid: 'settings-changed' },
  { value: 'all', label: 'Ganzes Caddyfile', testid: 'settings-all' },
])
// A search looks everywhere.
const visible = computed(() => withBlocks(lines.value, l => search.value.trim() ? matches(l, search.value) : shown.value === 'all' || l.state === 'changed'))
const line = computed(() => visible.value.find(l => l.path === selected.value) ?? null)

/** Where a block closes: behind its last line. */
const rows = computed(() => {
  const out: ({ line: SettingLine } | { close: number, key: string })[] = []
  const open: SettingLine[] = []
  for (const l of visible.value) {
    while (open.length && !l.within.includes(open.at(-1)!.path)) { const o = open.pop()!; out.push({ close: o.depth, key: o.path }) }
    out.push({ line: l })
    if (l.opens) open.push(l)
  }
  while (open.length) { const o = open.pop()!; out.push({ close: o.depth, key: o.path }) }
  return out
})
const indent = (depth: number) => ({ paddingLeft: `${1 + depth * 1.25}rem` })
</script>

<template>
  <div class="space-y-4">
    <div class="flex flex-wrap items-center gap-3">
      <SegmentedControl v-model="shown" :options="options" label="Einstellungen filtern" />
      <Input v-model="search" type="search" class="max-w-xs" aria-label="Einstellung suchen" placeholder="Suchen, z. B. IP oder Update" data-testid="settings-search" />
    </div>
    <p v-if="weaker.length" class="rounded-lg border border-status-warning/30 bg-status-warning-subtle px-3 py-2 text-sm" role="note" data-testid="settings-weaker">
      {{ weaker.length === 1 ? 'Eine Einstellung sperrt' : `${formatNumber(weaker.length)} Einstellungen sperren` }} weniger als ab Werk:
      <template v-for="(l, i) in weaker" :key="l.path">
        {{ i ? ', ' : '' }}<button type="button" class="font-mono text-xs underline underline-offset-4" @click="selected = l.path">{{ l.path }}</button>
      </template>
    </p>
    <div class="grid items-start gap-6 xl:grid-cols-[minmax(0,1.8fr)_minmax(0,1fr)]">
      <div class="overflow-hidden rounded-xl border bg-muted/50 py-2 font-mono text-[13px] leading-6" data-testid="caddyfile-settings">
        <p v-if="!visible.length" class="px-4 py-2 font-sans text-sm text-muted-foreground">
          {{ search.trim() ? 'Keine Einstellung gefunden.' : 'Alles steht wie ab Werk.' }}
        </p>
        <template v-for="r in rows" :key="'line' in r ? r.line.path : `${r.key}}`">
          <div v-if="!('line' in r)" class="border-l-4 border-transparent text-muted-foreground" :style="indent(r.close)">
            }
          </div>
          <template v-else>
            <button
              type="button"
              class="flex w-full flex-wrap items-center gap-x-3 border-l-4 py-0.5 pr-3 text-left outline-none hover:bg-muted focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
              :class="[r.line.weaker ? 'border-status-warning bg-status-warning-subtle' : r.line.state === 'changed' ? 'border-primary bg-card' : 'border-transparent', selected === r.line.path ? 'ring-1 ring-ring ring-inset' : '']"
              :style="indent(r.line.depth)"
              :aria-expanded="selected === r.line.path"
              data-testid="setting-line"
              :data-setting="r.line.path"
              :data-state="r.line.state"
              @click="selected = selected === r.line.path ? '' : r.line.path"
            >
              <span class="min-w-0 [overflow-wrap:anywhere]" :class="r.line.state === 'changed' || r.line.state === 'block' ? '' : 'text-muted-foreground'"><template v-if="r.line.state === 'none'"># </template><span :class="r.line.state === 'changed' || r.line.opens ? 'font-semibold' : ''">{{ r.line.name }}</span>{{ r.line.value ? ` ${r.line.value}` : '' }}{{ r.line.opens ? ' {' : '' }}</span>
              <span v-if="r.line.state === 'changed'" class="sr-only">geändert</span>
            </button>
            <div v-if="selected === r.line.path" class="border-y bg-card px-4 py-4 font-sans xl:hidden">
              <SettingLineDetail :line="r.line" />
            </div>
          </template>
        </template>
      </div>
      <div class="sticky top-20 hidden rounded-xl border bg-card p-4 xl:block" aria-live="polite">
        <SettingLineDetail v-if="line" :line="line" />
        <p v-else class="text-sm text-muted-foreground">
          Farbig und fett ist, was du geändert hast. Klick auf eine Zeile: Hier steht dann, was sie tut, was ab Werk gilt und woher der Wert kommt.
        </p>
      </div>
    </div>
  </div>
</template>
