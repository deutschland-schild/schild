<script setup lang="ts">
import { ArrowLeft, ArrowRight, ArrowUpRight, Box, ChevronRight, ListOrdered, Maximize, Minimize } from 'lucide-vue-next'
import { scenes, type Scene, type Part } from '~/utils/architecture'

defineProps<{ standalone?: boolean }>()
const hover = ref(-1)
const panel = ref<'parts' | 'steps' | 'details'>('parts')
const titles = { System: 'Explore Schild', Gateway: 'Inside the gateway', 'App presets': 'App presets', Cluster: 'Gateway cluster' }
const intros = {
  System: 'Pull the layers apart to see how Schild fits together. Choose a part to explore its role.',
  Gateway: 'Follow a request from Caddy through the gate to your application. Select a check to see how it works.',
  'App presets': 'Pick an application to see which routes Schild limits and which it only counts by default.',
  Cluster: 'Three example gateways share updates in the background. Each checks requests locally.',
}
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
watch([part,panel], () => { if (inspector.value) inspector.value.scrollTop = 0 })
const mounted = useMounted()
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

let savedPanel: typeof panel.value = 'parts'
function follow(index: number) {
  if (step.value < 0) savedPanel = panel.value
  if (step.value < 0) saved.value = history.value
  const point = tour[index]
  panel.value = point ? 'details' : savedPanel
  hover.value = -1
  step.value = point ? index : -1
  history.value = point ? [{ ...point }] : saved.value
}

function visit(target: Scene, name = scenes[target][0]!.name) {
  if (step.value >= 0) follow(-1)
  panel.value = 'details'
  hover.value = -1
  if (scene.value === target && current.value.part === name) return
  history.value.push({ scene: target, part: name })
}

function openView(view: Scene) {
  visit(view)
  panel.value = 'parts'
}

function select(node: Part) {
  if (scene.value === 'System' && (node.name === 'Gateway' || node.name === 'Cluster' || node.name === 'App presets')) {
    openView(node.name)
  }
  else visit(scene.value, node.name)
}

function back() {
  if (step.value >= 0) return follow(-1)
  if (panel.value !== 'steps' && history.value.length > 1) history.value.pop()
  panel.value = 'parts'
  hover.value = -1
}

const peers = [[300, 93], [112, 324], [488, 324]] as const
const position = ([x, y]: readonly [number, number]) => ({ left: x / 6 + '%', top: y / 4.7 + '%' })
const route = computed(() => 'routes' in part.value ? part.value.routes[routeIndex.value] : undefined)
const methods = computed(() => {
  if (route.value?.label === 'API writes') return 'POST · PUT · PATCH · DELETE'
  return route.value?.label === 'Search' ? 'GET · HEAD' : 'POST'
})
</script>

<template>
  <section id="architecture" ref="root" class="atlas" :class="{ standalone }" aria-label="Schild architecture">
    <header>
      <NuxtLink class="brand" to="/developers#architecture"><BrandMark shield="#5147ed" class="size-7" /> SCHILD</NuxtLink>
      <span class="title">Architecture</span>
      <div class="grow" />
      <button class="outline-button" @click="panel = 'steps'"><ListOrdered /> Steps</button>
      <button class="outline-button" @click="panel = 'parts'"><Box /> Parts</button>
    </header>
    <div class="frame">
      <div class="world">
        <AssemblyViewer v-if="!isMesh" :names="nodes.map(n => n.name)" :selected="nodes.indexOf(part)" :highlight="hover"
          @select="i => select(nodes[i]!)" @hover="hover = $event" />
        <div v-else class="mesh">
          <svg class="absolute inset-0 size-full" viewBox="0 0 600 470" fill="none" aria-hidden="true">
            <path d="M300 93 112 324H488Z" stroke="white" stroke-width="9" />
            <path d="M300 93 112 324H488Z" stroke="var(--accent)" stroke-width="3" stroke-dasharray="8 5" />
          </svg>
          <span v-for="(point, i) in peers" :key="i" class="unit" :style="position(point)">
            <ArchitectureModel />
            <span class="caption">Peer {{ ['A', 'B', 'C'][i] }}</span>
          </span>
          <div class="mesh-label">↔ {{ part.name }}</div>
        </div>
        <nav class="tabs" aria-label="Architecture views">
          <button v-for="view in views" :key="view" :aria-pressed="scene === view" @click="openView(view)">{{ view === 'App presets' ? 'Presets' : view }}</button>
        </nav>
        <NuxtLink v-if="!standalone" class="expand" to="/developers/explorer" aria-label="Open full viewer"><Maximize /></NuxtLink>
        <button v-else-if="mounted && isSupported" class="expand" aria-label="Toggle full screen" @click="toggle()"><Minimize v-if="isFullscreen" /><Maximize v-else /></button>
      </div>
      <aside ref="inspector" class="inspector">
        <template v-if="panel === 'steps'">
          <p class="eyebrow">Guided tour · 6 steps</p>
          <h2>Follow a login</h2>
          <p>See what happens when someone signs in to a Laravel application.</p>
          <button v-for="(point, i) in tour" :key="point.part" class="row" :class="{ active: step === i }" @click="follow(i)">
            <small>0{{ i + 1 }}</small>{{ point.part }}<ArrowRight />
          </button>
        </template>
        <template v-else-if="panel === 'parts'">
          <p class="eyebrow">Architecture · 3D</p>
          <h2>{{ titles[scene] }}</h2>
          <p>{{ intros[scene] }}</p>
          <h3>{{ isMesh ? 'Shared across peers' : 'Explore by part' }}</h3>
          <button v-for="(node, i) in nodes" :key="node.name" class="row" :class="{ active: hover === i }"
            @mouseenter="hover = i" @mouseleave="hover = -1" @focus="hover = i" @blur="hover = -1" @click="select(node)">
            <small>0{{ i + 1 }}</small>{{ node.name }}<ArrowRight />
          </button>
        </template>
        <template v-else>
          <button class="return" @click="panel = 'parts'"><ArrowLeft /> {{ scene }} · All parts</button>
          <h2>{{ part.name }}</h2>
          <p>{{ part.description }}</p>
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
        </template>
      </aside>
    </div>
    <footer>
      <button class="outline-button" aria-label="Back" :disabled="step < 0 && history.length === 1 && panel === 'parts'" @click="back"><ArrowLeft /></button>
      <div class="progress grow" aria-live="polite">
        <span>{{ step < 0 ? 'Laravel login · 6 steps' : tour[step]?.text }}</span>
        <div class="mt-2 flex gap-1">
          <span v-for="n in tour.length" :key="n" class="bar" :class="{ done: step >= n-1 }" />
        </div>
      </div>
      <button class="primary" @click="follow(step + 1)">{{ step < 0 ? 'Start tour' : step === tour.length-1 ? 'Finish' : 'Next' }} <ArrowRight /></button>
    </footer>
  </section>
</template>

<style scoped>
.atlas {
  --accent:#5147ed;
  --line:#dce1ea;
  container-type:inline-size;
  background:white;
  color:#202238;
  display:grid;
  grid-template-rows:auto minmax(0,1fr) auto;
  margin-top:32px;
  border:1px solid var(--line);
  border-radius:18px;
  overflow:hidden;
}
.standalone { margin:0; border:0; border-radius:0; height:100dvh; min-height:600px; }
header,footer,.brand,.tabs,.outline-button,.primary,.expand,.row,.return,.action { display:flex; align-items:center; gap:10px; }
header,footer { padding:14px clamp(14px,3cqw,52px); }
header { border-bottom:1px solid var(--line); }
footer { border-top:1px solid var(--line); gap:18px; }
.brand { font-size:16px; font-weight:850; letter-spacing:.18em; }
.title { margin-left:10px; border-left:1px solid var(--line); padding-left:20px; font-weight:700; font-size:14px; }
button,.expand { cursor:pointer; font-weight:650; font-size:14px; }
button:disabled { opacity:.4; cursor:default; }
button svg,.expand svg { width:18px; height:18px; flex:none; }
.outline-button,.primary,.expand,.tabs { background:white; border:1px solid var(--line); padding:10px 13px; border-radius:12px; }
.primary,.tabs button[aria-pressed=true],.chip[aria-pressed=true] { color:white; background:var(--accent); }
.primary { padding-inline:20px; border-color:transparent; white-space:nowrap; }
.frame { display:grid; grid-template-columns: minmax(0,1fr) clamp(300px,31cqw,490px); min-height:0; }
.atlas:not(.standalone) .frame { height:560px; }
.world {
  position:relative; isolation:isolate; overflow:hidden; container-type:inline-size;
  background:radial-gradient(ellipse at 42% 52%,#fff,#edf0f7 85%);
}
.world::before {
  content:''; position:absolute; inset:0; pointer-events:none; opacity:.5;
  background:radial-gradient(#bac3d4 .85px,transparent 1px) center/20px 20px;
}
.tabs,.expand { position:absolute; top:16px; box-shadow:0 3px 12px #33415506; }
.tabs { left:16px; padding:4px; gap:1px; }
.tabs button { border-radius:9px; padding:8px 11px; }
.expand { right:16px; padding:11px; }
.inspector { padding:clamp(22px,2.5cqw,44px); border-left:1px solid var(--line); overflow:auto; }
.inspector p { font-size:clamp(14px,1.05cqw,17px); line-height:1.55; color:#566778; }
.inspector .eyebrow,.return { color:var(--accent); font-size:12px; font-weight:700; }
.eyebrow { font-family:var(--font-mono); text-transform:uppercase; letter-spacing:.06em; }
h2 { font-size:clamp(27px,2.45cqw,42px); line-height:1.04; font-weight:760; letter-spacing:-.05em; margin:18px 0; }
h3 { margin:26px 0 10px; font-size:15px; font-weight:700; }
.row { width:100%; gap:14px; text-align:left; padding:14px 5px; border-bottom:1px solid var(--line); font-size:clamp(14px,1cqw,16px); }
.row small { font:600 12px var(--font-mono); color:#657284; }
.row svg { margin-left:auto; }
.row.active,.row:hover,.outline-button:enabled:hover,.expand:hover { color:var(--accent); background:#f6f6ff; }
.action,.chip { padding:8px 10px; font-size:13px; background:#f1f2ff; border-radius:9px; color:var(--accent); }
.progress { color:#526579; font-size:14px; }
.bar { height:5px; border-radius:8px; background:#e4e9ec; flex:1; }
.done { background:var(--accent); }
.mesh { position:absolute; width:min(94%,80vh); aspect-ratio:600/470; top:50%; left:50%; transform:translate(-50%,-50%); }
.unit,.mesh-label { position:absolute; transform:translate(-50%,-50%); }
.unit { width:18%; aspect-ratio:1; }
.caption,.mesh-label { white-space:nowrap; font-size:14px; font-weight:600; }
.caption { position:absolute; top:90%; left:50%; transform:translateX(-50%); }
.mesh-label { left:50%; top:53%; color:var(--accent); }
@container (max-width: 800px) {
  .frame { grid-template-columns:1fr; grid-template-rows:clamp(340px,68cqw,460px) minmax(0,1fr); overflow:auto; }
  .atlas:not(.standalone) .frame { height:760px; }
  .standalone .frame { grid-template-rows:clamp(320px,47dvh,470px) minmax(180px,1fr); }
  .inspector { border:0; border-top:1px solid var(--line); padding:18px; }
  .title { display:none; }
  header,footer { padding:10px; gap:6px; }
  .brand { font-size:12px; gap:4px; }
  .outline-button,.primary { padding:8px; font-size:12px; gap:4px; }
  .tabs { left:6px; top:8px; padding:2px; }
  .tabs button { font-size:11px; padding:7px 5px; }
  .expand { right:6px; top:8px; padding:7px; }
  .progress { font-size:12px; }
  .standalone footer { height:96px; }
  footer { min-height:96px; }
  h2 { margin:10px 0; }
}
</style>
