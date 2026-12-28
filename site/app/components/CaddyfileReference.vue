<script setup lang="ts">
import { caddyfileLines, snippet, type SettingRow } from '~/utils/caddyfileReference'

// Every setting in one Caddyfile (docs/gateway/05-caddyfile.md). A click on a line shows its row of the tables
// below: beside the Caddyfile on wide screens, under the line on others.
const props = defineProps<{ code: string, rows: Map<string, SettingRow> }>()

const lines = computed(() => caddyfileLines(props.code, props.rows))
const selected = ref(-1)
const query = ref('')
const copied = ref(false)

const line = computed(() => lines.value[selected.value])
const row = computed(() => line.value && props.rows.get(line.value.path))
const text = computed(() => selected.value < 0 ? '' : snippet(lines.value, selected.value))

const plain = (r?: SettingRow) => [...(r?.meaning ?? []), ...(r?.values ?? [])].map(t => t.text).join('')
const found = computed(() => {
  const words = query.value.toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return undefined
  return new Set(lines.value.flatMap((l, i) => {
    if (!l.id) return []
    const all = `${l.path} ${l.name} ${l.value} ${l.comment} ${plain(props.rows.get(l.path))}`.toLowerCase()
    return words.every(w => all.includes(w)) ? [i] : []
  }))
})
watch(found, (now) => {
  const first = now && [...now][0]
  if (first !== undefined) selected.value = first
})

function select(i: number) {
  selected.value = i
  history.replaceState(history.state, '', `#${lines.value[i]!.id}`)
}
function selectFromHash() {
  const i = lines.value.findIndex(l => l.id && l.id === location.hash.slice(1))
  if (i < 0) return
  selected.value = i
  nextTick(() => document.getElementById(lines.value[i]!.id)?.scrollIntoView({ block: 'center' }))
}
onMounted(() => {
  selectFromHash()
  addEventListener('hashchange', selectFromHash)
})
onBeforeUnmount(() => removeEventListener('hashchange', selectFromHash))

async function copy() {
  await navigator.clipboard.writeText(text.value)
  copied.value = true
  setTimeout(() => (copied.value = false), 1500)
}
</script>

<template>
  <div class="not-prose my-6">
    <div class="flex flex-wrap items-center gap-x-4 gap-y-2">
      <input
        v-model="query" type="search" aria-label="Einstellung suchen" placeholder="Suchen, zum Beispiel Update oder IP"
        class="min-h-11 w-full max-w-md rounded-lg border border-slate bg-white px-4 text-base text-ink"
      >
      <p class="text-sm text-slate" role="status">
        {{ !found ? 'Klick auf eine Zeile für die Einzelheiten.' : found.size === 1 ? '1 Zeile gefunden' : `${found.size} Zeilen gefunden` }}
      </p>
    </div>

    <div class="mt-4 grid items-start gap-8 xl:grid-cols-[minmax(0,1.8fr)_minmax(0,1fr)]">
      <div class="overflow-hidden rounded-xl border border-line bg-paper py-3 font-mono text-[13px] leading-6 text-ink">
        <template v-for="(l, i) in lines" :key="i">
          <component
            :is="l.id ? 'button' : 'div'" :id="l.id || undefined" :type="l.id ? 'button' : undefined"
            :aria-expanded="l.id ? i === selected : undefined"
            class="reference-line" :class="[{ 'is-selected': i === selected, 'opacity-35': found && !found.has(i) }]"
            :style="{ '--depth': l.depth }"
            @click="l.id && select(i)"
          >
            <span class="reference-code" :class="{ 'text-slate': l.off }"><span v-if="l.off" aria-hidden="true"># </span><span :class="{ 'reference-name': l.id }">{{ l.name }}</span><template v-if="l.value">{{ ' ' }}<span :class="{ 'text-signal-deep': !l.off }">{{ l.value }}</span></template>{{ l.opens && l.name !== '{' ? ' {' : '' }}</span>
            <span v-if="l.comment" class="reference-comment"># {{ l.comment }}</span>
          </component>
          <div v-if="i === selected && row" class="border-y border-line bg-white px-4 py-4 font-sans xl:hidden">
            <CaddyfileSetting :line="line!" :row="row" :snippet="text" :copied="copied" @copy="copy" />
          </div>
        </template>
      </div>
      <div class="sticky top-20 hidden max-h-[calc(100vh-6rem)] overflow-y-auto border-t-4 border-ink pt-4 xl:block" aria-live="polite">
        <CaddyfileSetting v-if="line && row" :line="line" :row="row" :snippet="text" :copied="copied" @copy="copy" />
        <p v-else class="leading-relaxed text-slate">Klick links auf eine Zeile. Hier steht dann, was sie tut und welche Werte sie annimmt.</p>
      </div>
    </div>
  </div>
</template>

<style scoped>
.reference-line {
  display: grid; width: 100%; min-height: 1.5rem; column-gap: 1rem; padding: 2px 1rem 2px calc(1rem + var(--depth) * 2ch); text-align: left;
  grid-template-columns: minmax(0, 1fr);
}
button.reference-line { cursor: pointer; }
button.reference-line:hover { background: var(--color-mist); }
button.reference-line:focus-visible { outline-offset: -3px; }
.reference-line.is-selected { background: var(--color-signal-soft); }
.reference-code { overflow-wrap: anywhere; }
.reference-name { font-weight: 600; text-decoration: underline; text-decoration-color: var(--color-line); text-underline-offset: 4px; }
.reference-comment { color: var(--color-slate); padding-left: 2ch; }
.is-selected .reference-comment, .is-selected .reference-code { color: var(--color-ink); }
@media (min-width: 640px) {
  .reference-line { grid-template-columns: minmax(0, calc(44ch - var(--depth) * 2ch)) minmax(0, 1fr); }
  .reference-comment { padding-left: 0; }
}
@media (min-width: 1536px) {
  .reference-line { grid-template-columns: minmax(0, calc(64ch - var(--depth) * 2ch)) minmax(0, 1fr); }
}
</style>
