<script setup lang="ts">
import { ArrowLeft, ArrowRight, ArrowUpRight, ChevronRight, Maximize2, Minimize2, Route, X } from 'lucide-vue-next'
import { scenes, type Scene, type Part } from '~/utils/architecture'

type View = { scene: Scene, part: string, route?: number }
const views = Object.keys(scenes) as Scene[]
const history = ref<View[]>([{ scene: 'System', part: 'Gateway' }])
const current = computed(() => history.value.at(-1)!)
const scene = computed(() => current.value.scene)
const nodes = computed<readonly Part[]>(() => scenes[scene.value])
const part = computed(() => nodes.value.find(item => item.name === current.value.part)!)
function chooseRoute(index: number) {
  if (step.value >= 0) visit(scene.value, part.value.name)
  current.value.route = index
}

const isMesh = computed(() => scene.value === 'Cluster')
const root = ref<HTMLElement>()
const inspector = ref<HTMLElement>()
watch(part, () => { if (inspector.value) inspector.value.scrollTop = 0 })
const { isFullscreen, toggle, isSupported } = useFullscreen(root)
const routeIndex = computed(() => current.value.route ?? 0)
const step = ref(-1)
const tour = [
  { scene: 'Gateway', part: 'Caddy', text: 'A visitor submits POST /login. Caddy calls Schild.' },
  { scene: 'Gateway', part: 'Gate', text: 'The gate applies the checks for this website.' },
  { scene: 'App presets', part: 'Laravel', text: 'The login route matches a built-in limit of 10 requests per minute.' },
  { scene: 'Gateway', part: 'Rate limits', text: 'The gateway checks the local counter for this client.' },
  { scene: 'Gateway', part: 'Proxy', text: 'If all checks pass, Caddy forwards the request to Laravel.' },
  { scene: 'Cluster', part: 'Counters', text: 'In parallel, cluster peers share counters in the background.' },
] satisfies (View & { text: string })[]

// Keep manual exploration and the guided example separate so closing it restores the exact selection.
const saved = ref<View[]>([])

function follow(index: number) {
  if (step.value < 0) saved.value = history.value
  const point = tour[index]
  step.value = point ? index : -1
  history.value = point ? [{ ...point }] : saved.value
}

function visit(target: Scene, name = scenes[target][0]!.name) {
  if (step.value >= 0) follow(-1)
  if (scene.value === target && current.value.part === name) return
  history.value.push({ scene: target, part: name })
}

function select(node: Part) {
  if (scene.value === 'System' && (node.name === 'Gateway' || node.name === 'Cluster' || node.name === 'App presets')) {
    if (node.name === 'App presets') visit(node.name, 'Laravel')
    else visit(node.name)
  }
  else visit(scene.value, node.name)
}

function back() {
  if (step.value >= 0) follow(-1)
  else if (history.value.length > 1) history.value.pop()
}

const points = [[300, 235], [510, 235], [405, 375], [195, 375], [90, 235], [195, 95], [405, 95]] as const
const peers = [[300, 93], [112, 324], [488, 324]] as const
const position = ([x, y]: readonly [number, number]) => ({ left: x / 6 + '%', top: y / 4.7 + '%' })
function wire(index: number) {
  const [x, y] = points[index]!
  const dy = (y - 235) / 2
  return 'M300 235 L' + x + ' ' + (235 + dy) + ' V' + y
}
const route = computed(() => 'routes' in part.value ? part.value.routes[routeIndex.value] : undefined)
const methods = computed(() => {
  if (route.value?.label === 'API writes') return 'POST · PUT · PATCH · DELETE'
  return route.value?.label === 'Search' ? 'GET · HEAD' : 'POST'
})
</script>

<template>
  <section id="architecture" ref="root" class="atlas mt-8 rounded-card border border-mist-line bg-white shadow-sm" aria-label="Schild architecture">
    <div class="toolbar flex items-center justify-between gap-2 border-b border-mist-line p-3">
      <button class="tool" aria-label="Back one selection" :disabled="history.length === 1 && step < 0" @click="back"><ArrowLeft /></button>
      <nav class="tabs flex flex-1 gap-1" aria-label="Architecture views">
        <button v-for="view in views" :key="view" :aria-pressed="scene === view"
          @click="view === 'App presets' ? visit(view, 'Laravel') : visit(view)">{{ view }}</button>
      </nav>
      <button v-if="isSupported" class="tool" :aria-label="isFullscreen ? 'Exit full screen' : 'Full screen'" @click="toggle()">
        <Minimize2 v-if="isFullscreen" /><Maximize2 v-else />
      </button>
    </div>

    <div class="frame">
      <div class="world">
        <div class="stage">
          <svg class="absolute inset-0 size-full" viewBox="0 0 600 470" fill="none" aria-hidden="true">
            <defs>
              <pattern id="map-grid" width="64" height="32" patternUnits="userSpaceOnUse">
                <path d="M0 16 32 0 64 16 32 32Z" stroke="#bfd1e2" stroke-width=".65" />
                <circle cx="32" r="2" fill="#abc2d7" />
              </pattern>
            </defs>
            <rect width="600" height="470" fill="url(#map-grid)" opacity=".6" />
            <g v-if="isMesh">
              <path d="M300 93 112 324H488Z" stroke="#fff" stroke-width="10" />
              <path d="M300 93 112 324H488Z" stroke="var(--color-signal)" stroke-width="3" stroke-dasharray="8 5" />
              <g v-for="transform in ['translate(206 208) rotate(-51)', 'translate(394 208) rotate(51)', 'translate(300 324)']" :key="transform" :transform="transform">
                <rect x="-24" y="-11" width="48" height="22" rx="11" fill="white" stroke="#bfd5d0" />
                <path d="M-14 0H14 M-9 -5L-14 0L-9 5 M9 -5L14 0L9 5" stroke="var(--color-signal)" stroke-width="2.5" />
              </g>
            </g>
            <g v-for="(node, i) in isMesh ? [] : nodes.slice(1)" :key="node.name" class="wire"
              :class="{ lit: node === part }" @click="select(node)">
              <path :d="wire(i + 1)" stroke="white" stroke-width="10" />
              <path :d="wire(i + 1)" class="trace" :stroke-dasharray="node.icon === 'lab' ? '5 6' : undefined" />
              <path :d="wire(i + 1)" stroke="transparent" stroke-width="24" />
            </g>
          </svg>
          <template v-if="isMesh">
            <span v-for="(point, i) in peers" :key="i" class="unit" :style="position(point)">
              <ArchitectureModel icon="website" active />
              <span class="caption">Peer {{ ['A', 'B', 'C'][i] }}</span>
            </span>
            <div class="mesh-label">↔ {{ part.name }}</div>
          </template>
          <template v-else>
            <button v-for="(node, i) in nodes" :key="node.name" class="unit" :class="{ core: !i }"
              :style="position(points[i]!)" :aria-pressed="part === node" aria-controls="map-details" @click="select(node)">
              <ArchitectureModel :icon="node.icon" :name="node.name" :active="node === part" />
              <span class="caption">{{ node.name }}
                <ChevronRight v-if="scene === 'System' && ['Gateway', 'Cluster', 'App presets'].includes(node.name)" class="size-3" />
              </span>
            </button>
          </template>
        </div>
        <div class="guide">
          <template v-if="step >= 0">
            <button class="tool" :aria-label="step ? 'Previous step' : 'Close tour'" @click="follow(step - 1)"><ArrowLeft v-if="step" /><X v-else /></button>
            <div class="flex-1" aria-live="polite">
              <p class="font-mono text-xs font-semibold text-signal-deep">Laravel login · {{ step + 1 }}/{{ tour.length }}</p>
              {{ tour[step]?.text }}
              <div class="mt-1 flex gap-1" aria-hidden="true">
                <span v-for="n in tour.length" :key="n" class="h-1 w-6 rounded-full" :class="n <= step + 1 ? 'bg-signal' : 'bg-mist-line'" />
              </div>
            </div>
            <button class="tool" :aria-label="step === tour.length - 1 ? 'Finish tour' : 'Next step'" @click="follow(step + 1)">
              <X v-if="step === tour.length - 1" /><ArrowRight v-else />
            </button>
          </template>
          <template v-else>
            <span class="hint">{{ isMesh ? 'Background sync · Example' : scene === 'App presets' ? 'Choose an app to see its routes' : 'Select a module or connection' }}</span>
            <button class="tour" @click="follow(0)"><Route class="size-4" /> Trace a Laravel login <ArrowRight class="size-4" /></button>
          </template>
        </div>
      </div>
      <div id="map-details" ref="inspector" class="inspector" aria-live="polite">
        <p class="font-mono text-xs font-semibold text-signal-deep">{{ part.area }}</p>
        <h2 class="my-2 font-display text-2xl font-bold">{{ part.name }}</h2>
        <div v-if="isMesh" class="mb-3 flex flex-wrap gap-1">
          <button v-for="flow in nodes" :key="flow.name" class="chip" :aria-pressed="flow === part" @click="select(flow)">{{ flow.name }}</button>
        </div>
        <p class="text-sm leading-relaxed text-slate">{{ part.description }}</p>
        <div v-if="'routes' in part && route" class="mt-3">
          <div class="flex flex-wrap gap-1">
            <button v-for="(item, i) in part.routes" :key="item.label" class="chip" :aria-pressed="routeIndex === i" @click="chooseRoute(i)">{{ item.label }}</button>
          </div>
          <div class="mt-3 rounded-xl bg-mist p-3 text-xs">
            <code class="block text-slate">{{ methods }}</code>
            <code class="block break-all font-semibold">{{ route.path }}</code>
            <div class="mt-2 flex flex-wrap justify-between gap-1 font-semibold">
              <span>{{ route.rate }}</span>
              <span :class="route.block ? 'text-signal-deep' : 'text-link'">{{ route.block ? 'Limit' : 'Observe' }} by default</span>
            </div>
          </div>
        </div>
        <div class="my-3 flex flex-wrap gap-2">
          <button v-if="scene === 'System' && part.name === 'Gateway'" class="action" @click="visit('Gateway')">Open gateway <ArrowRight /></button>
          <button v-if="part.name === 'Rate limits'" class="action" @click="visit('App presets', 'Laravel')">App presets <ArrowRight /></button>
          <button v-if="'sync' in part" class="action" @click="visit('Cluster', part.sync)">Cluster · {{ part.sync }} <ArrowRight /></button>
          <button v-if="'routes' in part" class="action" @click="visit('Gateway', 'Rate limits')">Gateway · Rate limits <ArrowRight /></button>
          <button v-if="isMesh" class="action" @click="visit('Gateway', part.name === 'Counters' ? 'Rate limits' : 'Gate')">Gateway modules <ArrowRight /></button>
        </div>
        <ul class="divide-y divide-mist-line border-t border-mist-line">
          <li v-for="(url, label) in part.links" :key="url">
            <NuxtLink :to="url" class="flex items-center justify-between gap-2 py-2.5 text-sm font-semibold hover:text-signal-deep hover:underline">
              {{ label }} <ArrowUpRight v-if="url.startsWith('https:')" class="size-4" /><ChevronRight v-else class="size-4 text-signal-deep" />
            </NuxtLink>
          </li>
        </ul>
      </div>
    </div>
  </section>
</template>

<style scoped>
.atlas { container-type: inline-size; overflow: hidden; scroll-margin-top: 12px; }
.atlas:fullscreen { margin: 0; border: 0; border-radius: 0; overflow: auto; }
button { cursor: pointer; }
button:disabled { opacity: .35; cursor: default; }
.tool, .tabs button, .tour, .chip, .action {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: .45rem;
  font-weight: 600;
  font-size: .8125rem;
  padding: .55rem .85rem;
  border-radius: .7rem;
}
.tool { width: 36px; height: 36px; padding: 0; flex: none; background: white; border: 1px solid var(--color-mist-line); }
.tool svg, .action svg { width: 16px; height: 16px; }
.tabs button:hover, .tool:enabled:hover, .chip:hover { background: var(--color-mist); }
.tabs button[aria-pressed=true], .tour { background: var(--color-ink); color: white; }
.tour:hover { background: var(--color-ink-700); }
.frame { display: grid; }
.world {
  container: world / inline-size;
  background: radial-gradient(ellipse at 50% 40%, #fbfdff, var(--color-mist) 78%);
  display: grid;
  grid-template-rows: 1fr auto;
  place-items: center;
  min-width: 0;
}
.stage { position: relative; width: min(100%, 460px); aspect-ratio: 600 / 470; }
.wire { cursor: pointer; }
.trace { stroke: #849eb9; stroke-width: 2.5; }
.lit .trace, .wire:hover .trace { stroke: var(--color-signal); stroke-width: 4; }
.unit {
  position: absolute;
  width: 18%;
  aspect-ratio: 1;
  transform: translate(-50%, -50%);
  border-radius: 22%;
}
.core { width: 24%; }
.caption, .mesh-label {
  display: flex;
  align-items: center;
  position: absolute;
  left: 50%;
  top: 84%;
  transform: translateX(-50%);
  background: white;
  border: 1px solid var(--color-mist-line);
  box-shadow: 0 2px 6px #152b4510;
  white-space: nowrap;
  font-weight: 650;
  font-size: clamp(11px, 2.2cqw, 15px);
  border-radius: 100px;
  padding: .18em .6em;
}
.unit:is(:hover, :focus-visible) .caption { border-color: var(--color-signal); }
.unit[aria-pressed=true] .caption, .chip[aria-pressed=true], .mesh-label { background: var(--color-signal-deep); color: white; }
.mesh-label { top: 49%; }
.guide {
  display: flex;
  gap: 12px;
  width: 100%;
  height: 104px;
  padding: 10px 18px;
  align-items: center;
  justify-content: space-between;
  font-size: 13px;
  background: #ffffff85;
  border-top: 1px solid var(--color-mist-line);
}
.hint { color: var(--color-slate); }
.inspector { min-width: 0; padding: 22px; scrollbar-gutter: stable; }
.chip { padding: .4rem .55rem; background: var(--color-paper); font-size: 12px; }
.action { background: var(--color-signal-tint); color: var(--color-signal-deep); padding: .4rem .6rem; }
.action:hover { text-decoration: underline; }
@container (min-width: 670px) {
  .stage { width: 100%; }
  .frame { grid-template-columns: minmax(0, 1fr) 310px; height: 568px; }
  .inspector { overflow: auto; border-left: 1px solid var(--color-mist-line); }
  .atlas:fullscreen .frame { grid-template-columns: minmax(0, 1fr) clamp(315px, 26vw, 420px); height: max(540px, calc(100dvh - 64px)); }
  .atlas:fullscreen .stage { width: min(100%, max(550px, calc(125dvh - 216px))); }
}
@container world (max-width: 500px) { .hint { display: none; } .guide { justify-content: center; } }
@container (max-width: 550px) {
  .hint { display: none; }
  .guide { justify-content: center; padding: 8px; gap: 6px; height: 106px; font-size: 12px; }
  .caption { padding-inline: 4px; }
  .caption svg { display: none; }
  .tabs { order: 3; flex-basis: 100%; justify-content: space-between; }
  .tabs button { font-size: 12px; padding: 8px 4px; }
  .toolbar { flex-wrap: wrap; padding: 8px; }
  .toolbar::before { content: "Architecture"; order: 1; font-weight: 700; font-size: 14px; }
  .toolbar .tool:last-child { order: 2; }
  .inspector { padding: 16px; }
}
</style>
