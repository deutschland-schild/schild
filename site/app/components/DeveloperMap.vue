<script setup lang="ts">
import { ArrowLeft, ArrowRight, ChevronDown, ChevronRight, Maximize, Minimize, X } from 'lucide-vue-next'
import { areas, scenes, type Scene, type Part } from '~/utils/architecture'

defineProps<{ standalone?: boolean }>()
const hover = ref(-1)
type Panel = 'parts' | 'steps' | 'details' | 'modules'
const panel = ref<Panel>('parts')
const sections = ['Overview', 'Modules', 'Gateway internals'] as const
const internalPath = ref<string | null>(null)
const packageFor: Record<string, string> = {
  Gateway: 'core', Gate: 'feature/hot_path/internal/request_path', Proxy: 'feature/hot_path/caddymodule', Caddy: 'feature/hot_path/caddymodule',
  Browser: 'feature/humancheck', 'Rate limits': 'feature/behaviour', Access: 'feature/accesslock',
  WAF: 'feature/waf', Dashboard: 'feature/dashboard', 'Agent API': 'feature/agent_api',
  Crawler: 'feature/crawlers', 'Portal API': 'feature/integration_api', Cluster: 'feature/cluster',
}
const groupSummary: Record<string, string> = {
  Visitor: 'Who sends requests to your site?',
  Gateway: 'How does Schild check and forward requests?',
  'Lab server': 'How will you manage a fleet of gateways?',
}
function toggleGroup(entry: string) {
  current.value.collapsed = expanded.value === entry
  hover.value = -1
  if (panel.value === 'modules' && !current.value.collapsed) current.value.part = entry
  current.value.group = entry
}
function highlightModule(name: string) {
  if (scene.value === 'System') hover.value = nodes.value.findIndex(node => node.name === name)
}
const titles = { System: 'Explore Schild', Gateway: 'Inside the gateway', 'App presets': 'App presets', Cluster: 'Gateway cluster' }
const intros = {
  System: 'Choose a component to explore it.',
  Gateway: 'Follow a request from Caddy through the gate to your application. Select a check to see how it works.',
  'App presets': 'Pick an application to see which routes Schild limits and which it only counts by default.',
  Cluster: 'Three example gateways share updates in the background. Each checks requests locally.',
}
type View = { scene: Scene, part: string, route?: number, collapsed?: boolean, group?: string, previousPanel?: Panel }
const history = ref<View[]>([{ scene: 'System', part: 'Gateway' }])
const current = computed(() => history.value.at(-1)!)
const scene = computed(() => current.value.scene)
const overview = computed(() => scene.value === 'System' && panel.value === 'parts')
const activeSection = computed(() => internalPath.value !== null ? 'Gateway internals'
  : overview.value || panel.value === 'steps' ? 'Overview' : 'Modules')
const nodes = computed<readonly Part[]>(() => scenes[scene.value])
const part = computed(() => nodes.value.find(item => item.name === current.value.part)!)
const layered = computed(() => internalPath.value === null && activeSection.value === 'Modules' && panel.value !== 'modules')
const moduleName = computed(() => scene.value === 'System' ? part.value.name : scene.value === 'Cluster' ? 'Cluster' : 'Gateway')
const area = computed(() => areas.find(group => group.parts.includes(moduleName.value)))
const expanded = computed(() => current.value.collapsed ? undefined : current.value.group ?? area.value?.entry)
const layers = computed(() => {
  const links = [{ label: 'Modules', open: () => showSection('Modules') }]
  const target = scene.value
  if (target !== 'System') {
    links.push({ label: moduleName.value, open: () => visit('System', moduleName.value) })
    if (panel.value === 'details') {
      const label = target === 'Gateway' ? 'Gateway checks' : target === 'Cluster' ? 'Peer sync' : 'App presets'
      links.push({ label, open: () => openView(target) })
    }
  }
  return links
})
function up() {
  layers.value.at(-1)!.open()
}
const packagePath = computed(() => scene.value === 'App presets' ? 'feature/behaviour/internal/behaviour_engine'
  : scene.value === 'Cluster' ? 'feature/cluster/internal/mesh' : packageFor[part.value.name])
function chooseRoute(index: number) {
  if (step.value >= 0) visit(scene.value, part.value.name)
  current.value.route = index
}

const isMesh = computed(() => scene.value === 'Cluster')
const root = ref<HTMLElement>()
const inspector = ref<HTMLElement>()
const directory = ref<HTMLElement>()
watch([part, panel], () => {
  if (inspector.value) inspector.value.scrollTop = 0
  if (layered.value && step.value < 0) inspector.value?.focus({ preventScroll: true })
  if (panel.value === 'modules') directory.value?.querySelector<HTMLElement>('[aria-expanded=true]')?.focus({ preventScroll: true })
}, { flush: 'post' })
const mounted = useMounted()
const { isFullscreen, toggle, isSupported } = useFullscreen(root)
const routeIndex = computed(() => current.value.route ?? 0)
const step = ref(-1)
const tour = [
  { scene: 'Gateway', part: 'Caddy', text: 'A scanner sends an SQL injection attempt to /index.php. Caddy calls Schild.' },
  { scene: 'Gateway', part: 'Gate', text: 'The gate applies the checks for this website.' },
  { scene: 'Gateway', part: 'WAF', text: 'A CRS rule matches. The gate stops the request and returns a block page with an incident number.' },
  { scene: 'Gateway', part: 'Rate limits', text: 'The scanner tries again and trips a second rule. The waf_repeat scenario blocks this client for 15 minutes.' },
  { scene: 'Cluster', part: 'Blocks', text: 'The gateway shares the signed block with its cluster peers.' },
  { scene: 'System', part: 'Application', text: 'The application received none of these requests. It needed no patch and no deploy.' },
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

function visit(target: Scene, name = scenes[target][0]!.name, nextPanel: Panel = 'details') {
  if (step.value >= 0) follow(-1)
  hover.value = -1
  const previousPanel = panel.value
  panel.value = nextPanel
  if (scene.value === target && current.value.part === name && previousPanel === nextPanel) return
  history.value.push({ scene: target, part: name, previousPanel })
}

function openView(view: Scene) {
  visit(view, undefined, 'parts')
}

function showSection(section: typeof sections[number]) {
  if (section === 'Gateway internals') {
    internalPath.value = ''
    return
  }
  internalPath.value = null
  if (section === 'Overview') openView('System')
  else {
    const name = moduleName.value
    if (step.value >= 0) follow(-1)
    if (layered.value || panel.value === 'modules') {
      while (history.value.length > 1 && !(panel.value === 'parts' && scene.value === 'System')) {
        panel.value = history.value.pop()!.previousPanel ?? 'parts'
      }
    }
    visit('System', name, 'modules')
    current.value.collapsed = false
  }
}

function switchTab(event: KeyboardEvent) {
  const tabs = (event.currentTarget as HTMLElement).querySelectorAll('button')
  const next = sections.indexOf(activeSection.value) + (event.key === 'ArrowLeft' ? -1 : 1)
  const index = event.key === 'Home' ? 0 : event.key === 'End' ? sections.length - 1
    : (next + sections.length) % sections.length
  showSection(sections[index]!)
  tabs[index]?.focus()
}

function select(node: Part) {
  visit(scene.value, node.name)
}

const subview = computed(() => {
  const name = part.value.name
  if (scene.value === 'System' && (name === 'Gateway' || name === 'Cluster')) return name
  if (scene.value === 'App presets' && name === 'Presets') return 'App presets'
})

function back() {
  if (step.value >= 0) return follow(-1)
  if (layered.value) return up()
  const previous = panel.value !== 'steps' && history.value.length > 1 ? history.value.pop() : undefined
  panel.value = previous?.previousPanel ?? 'parts'
  hover.value = -1
}

const route = computed(() => 'routes' in part.value ? part.value.routes[routeIndex.value] : undefined)
const methods = computed(() => {
  if (route.value?.label === 'API writes') return 'POST · PUT · PATCH · DELETE'
  return route.value?.label === 'Search' ? 'GET · HEAD' : 'POST'
})
function exploreAttack() {
  internalPath.value = null
  follow(0)
  nextTick(() => root.value?.scrollIntoView({ block: 'start' }))
}
defineExpose({ exploreAttack })
</script>

<template>
  <section id="architecture" ref="root" class="atlas" :class="{ standalone }" aria-label="Schild architecture">
    <h1 class="sr-only">Schild architecture for developers</h1>
    <header class="section-header dev-shell">
      <div class="sections" role="tablist" aria-label="Developer area"
        @keydown.left.prevent="switchTab" @keydown.right.prevent="switchTab"
        @keydown.home.prevent="switchTab" @keydown.end.prevent="switchTab">
        <button v-for="section in sections" :id="'tab-' + section" :key="section" role="tab"
          :aria-selected="activeSection === section" :tabindex="activeSection === section ? 0 : -1"
          aria-controls="architecture-view" @click="showSection(section)">{{ section }}</button>
      </div>
    </header>
    <div id="architecture-view" :class="{ layered }" class="frame dev-shell" role="tabpanel" @keydown.esc="layered && up()" :aria-labelledby="'tab-' + activeSection">
      <GatewayPackages v-if="internalPath !== null" class="packages" :initial="internalPath" @close="internalPath = null" />
      <div v-show="internalPath === null" class="world">
        <AssemblyViewer :nodes="nodes" :mesh="isMesh" :selected="part" :highlight="hover"
          @presets="visit('App presets')" @select="select" @hover="hover = $event" />
        <button v-if="mounted && isSupported" class="expand" aria-label="Toggle full screen" @click="toggle()"><Minimize v-if="isFullscreen" /><Maximize v-else /></button>
      </div>
      <nav v-if="activeSection === 'Modules'" ref="directory" class="inspector directory" aria-label="Modules">
          <h2 class="sr-only">Modules</h2>
          <section v-for="(group, i) in areas" :key="group.title" class="module-area">
            <h3>
              <button :aria-expanded="expanded === group.entry" :aria-controls="'modules-' + i"
                @click="toggleGroup(group.entry)">
                <small>0{{ i + 1 }}</small>{{ group.title }}<ChevronDown aria-hidden="true" />
              </button>
            </h3>
            <div v-show="expanded === group.entry" :id="'modules-' + i" class="module-list">
              <p>{{ groupSummary[group.entry] }}</p>
              <button v-for="name in group.parts" :key="name" class="module-row" :aria-current="layered && moduleName === name ? 'location' : undefined"
                @mouseenter="highlightModule(name)" @mouseleave="hover = -1"
                @focus="highlightModule(name)" @blur="hover = -1" @click="visit('System', name)">
                {{ name === 'Lab server' ? 'Fleet management' : name }}
                <ArrowRight aria-hidden="true" />
              </button>
            </div>
          </section>
      </nav>
      <aside v-if="panel !== 'modules'" v-show="internalPath === null" tabindex="-1" ref="inspector" class="inspector" :class="{ overview, detail: layered }">
        <nav v-if="layered" class="layer-path" aria-label="Module path">
          <button class="path-icon" aria-label="Up one level" @click="up"><ArrowLeft /></button>
          <div>
            <template v-for="(link,i) in layers" :key="link.label">
              <ChevronRight v-if="i" aria-hidden="true" />
              <button @click="link.open">{{ link.label }}</button>
            </template>
          </div>
          <button class="path-icon" aria-label="Close details" @click="showSection('Modules')"><X /></button>
        </nav>
        <template v-if="overview">
          <p class="kicker">Schild for developers</p>
          <h2>How Schild works</h2>
          <button v-for="(group, i) of areas" :key="group.title" class="area"
            @mouseenter="hover = nodes.findIndex(node => node.name === group.entry)" @mouseleave="hover = -1"
            @click="visit('System', group.entry)">
            <small>0{{ i + 1 }}</small>
            <span><strong>{{ group.title }}</strong>{{ group.text }}</span>
            <ArrowRight />
          </button>
          <button class="primary mt-5" @click="panel = 'steps'">Follow a blocked attack <ArrowRight /></button>
        </template>
        <template v-else-if="panel === 'steps'">
          <p class="eyebrow">Guided tour · 6 steps</p>
          <h2>Follow a blocked attack</h2>
          <p>See what happens when a scanner attacks an application behind Schild.</p>
          <button v-for="(point, i) in tour" :key="point.part" class="row" :class="{ active: step === i }" @click="follow(i)">
            <small>0{{ i + 1 }}</small>{{ point.part }}<ArrowRight />
          </button>
        </template>
        <template v-else-if="panel === 'parts'">
          <h2>{{ titles[scene] }}</h2>
          <p>{{ intros[scene] }}</p>
          <button v-for="(node, i) in nodes" :key="node.name" class="row" :class="{ active: hover === i }"
            @mouseenter="hover = i" @mouseleave="hover = -1" @focus="hover = i" @blur="hover = -1" @click="select(node)">
            <small>0{{ i + 1 }}</small>{{ node.name }}<ArrowRight />
          </button>
        </template>
        <template v-else>
          <h2>{{ part.name }}</h2>
          <p>{{ part.description }}</p>
          <button v-if="part.name === 'Lab server'" class="row" @click="visit('System','Agent API')">Agent API <ArrowRight /></button>
          <div v-if="isMesh" class="mb-3 flex flex-wrap gap-1">
            <button v-for="flow in nodes" :key="flow.name" class="chip" :aria-pressed="flow === part" @click="select(flow)">{{ flow.name }}</button>
          </div>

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
          <div v-if="subview === 'App presets'" class="groups mt-4">
            <button v-for="item in scenes['App presets'].slice(1)" :key="item.name"
              class="chip" @click="visit('App presets',item.name)">{{ item.name }}</button>
          </div>
          <div v-else-if="subview === 'Gateway'" class="mt-4">
            <button class="row" @click="openView('Gateway')">Gateway checks <ArrowRight /></button>
            <button class="row" @click="openView('App presets')">App presets <ArrowRight /></button>
            <button class="row" @click="internalPath = ''">Go packages <ArrowRight /></button>
          </div>
          <button v-else-if="subview === 'Cluster'" class="row mt-4" @click="openView('Cluster')">Peer sync <ArrowRight /></button>
          <div class="my-3 flex flex-wrap gap-2">
            <button v-if="part.name === 'Rate limits'" class="action" @click="visit('App presets', 'Laravel')">App presets <ArrowRight /></button>
            <button v-if="'sync' in part" class="action" @click="visit('Cluster', part.sync)">Cluster · {{ part.sync }} <ArrowRight /></button>

            <button v-if="isMesh" class="action" @click="visit('Gateway', part.name === 'Counters' ? 'Rate limits' : 'Gate')">Gateway modules <ArrowRight /></button>
          </div>
          <button v-if="packagePath" class="package-link" @click="internalPath = packagePath">
            <span>gateway/{{ packagePath }}</span> <ArrowRight />
          </button>
          <ArchitectureTopics :key="scene + part.name" :links="part.links"
            :initial-topic="part.name === 'Lab server' ? 'Fleet management' : undefined" :route="route" :methods="methods" />
        </template>
      </aside>
    </div>
    <footer class="dev-shell" v-if="internalPath === null && (step >= 0 || !overview)">
      <button class="outline-button" aria-label="Back" :disabled="step < 0 && history.length === 1 && panel === 'parts'" @click="back"><ArrowLeft /></button>
      <div v-if="step >= 0" class="progress grow">
        <div class="mb-2 flex justify-between gap-2">
          <span aria-live="polite">{{ step < 0 ? 'Follow a blocked attack' : tour[step]?.text }}</span>
          <button v-if="step >= 0" class="return" @click="follow(-1)">Exit</button>
        </div>
        <ol class="flex gap-2">
          <li v-for="(point,i) in tour" :key="point.part" class="min-w-0 flex-1">
            <button class="stop" :aria-label="'Step '+(i+1)+' · '+point.part" :aria-current="i === step ? 'step' : undefined" @click="follow(i)">
              <span class="bar" :class="{ done: step >= i }" />
              <span class="marker">{{ i+1 }} · {{ point.part }}</span>
            </button>
          </li>
        </ol>
      </div>
      <div v-else class="grow" />
      <button class="primary" @click="follow(step + 1)">{{ step < 0 ? 'Start tour' : step === tour.length-1 ? 'Finish' : 'Next' }} <ArrowRight /></button>
    </footer>
  </section>
</template>

<style scoped>
.atlas {
  container-name:atlas;
  --accent:var(--color-signal-deep);
  --line:var(--color-mist-line);
  container-type:inline-size;
  background:var(--color-mist);
  color:var(--color-ink);
  display:grid;
  grid-template-rows:auto minmax(0,1fr) auto;
  border-bottom:1px solid var(--color-line);
}
.atlas:fullscreen,.standalone { height:100dvh; min-height:610px; }
.standalone .dev-shell { width:100%; max-width:80rem; margin-inline:auto; padding-inline:clamp(20px,4cqw,56px); }
.frame { display:grid; grid-template-columns: 39fr 61fr; gap:3cqw; padding-block:12px 20px; min-height:0; }
.atlas:not(.standalone):not(:fullscreen) .frame { height:clamp(560px,44cqw,640px); }
.sections { display:flex; gap:28px; border-bottom:1px solid #cdd9e7; }
.sections button { padding:18px 2px 14px; color:var(--color-slate); border-bottom:3px solid transparent; font-size:16px; }
.sections button[aria-selected=true] { color:var(--accent); border-color:var(--color-signal); }
.sections button:hover { color:var(--color-ink); }
.groups { display:flex; gap:6px; flex-wrap:wrap; margin-bottom:14px; }
.packages { grid-column:1/-1; grid-row:1/-1; }
.directory { padding-block:8px; }
.module-area { border-bottom:1px solid #cdd9e7; }
.module-area h3 { margin:0; }
.module-area h3 button,.module-row {
  display:flex; align-items:center; width:100%; gap:14px; text-align:left;
}
.module-area h3 button { padding:18px 4px; font-size:17px; }
.module-area small { color:var(--accent); font:600 13px var(--font-mono); }
.module-area svg { margin-left:auto; color:var(--color-slate); }
.module-area [aria-expanded=true] svg { transform:rotate(180deg); color:var(--accent); }
.module-area .module-list p { font-size:14px; line-height:1.45; margin:-9px 0 14px 34px; }
.module-list { padding-bottom:16px; }
.module-row { background:white; padding:0 16px; min-height:46px; font-size:15px; font-weight:550; }
.module-row:first-of-type { border-radius:12px 12px 0 0; }
.module-row:last-child { border-radius:0 0 12px 12px; }
.module-row + .module-row { border-top:1px solid var(--line); }
.module-row svg { width:16px; }
.module-area button:is(:hover,:focus-visible),.module-area button:is(:hover,:focus-visible) svg { color:var(--accent); }
.module-row:is(:hover,:focus-visible) { background:#f2fcf6; }
.package-link { display:flex; align-items:center; gap:8px; text-align:left; color:var(--accent); overflow-wrap:anywhere; }
.package-link svg { flex:none; }
.world { position:relative; isolation:isolate; overflow:hidden; container-type:inline-size; grid-column:2; grid-row:1; }
.inspector { min-width:0; overflow:auto; grid-row:1; padding:24px 12px 24px 0; }
.overview { align-self:center; max-height:100%; padding-block:6px; }
footer,.outline-button,.primary,.expand,.row,.return,.action { display:flex; align-items:center; gap:10px; }
footer { border-top:1px solid #cdd9e7; gap:22px; padding-block:18px; }
button,.expand { cursor:pointer; font-weight:650; font-size:14px; }
button:disabled { opacity:.4; cursor:default; }
button svg,.expand svg { width:18px; height:18px; flex:none; }
.outline-button,.primary,.expand { background:white; border:1px solid var(--line); padding:10px 13px; border-radius:12px; }
.primary,.chip[aria-pressed=true] { color:white; background:var(--color-signal); }
.primary { padding-inline:18px; border-color:transparent; white-space:nowrap; }
.primary:hover { background:var(--accent); }
.expand { position:absolute; top:4px; }
.expand { right:0; padding:11px; }
.inspector p { font-size:16px; line-height:1.6; color:var(--color-slate); }
.overview p { font-size:clamp(16px,1.35cqw,18px); }
.inspector .kicker,.return { color:var(--accent); font-size:14px; font-weight:650; }
h2 { font-size:clamp(28px,2.7cqw,38px); line-height:1.08; font-weight:750; letter-spacing:-.04em; margin:16px 0; }
.overview h2 { font-size:clamp(32px,3.55cqw,48px); margin:12px 0 22px; }
h3 { margin:22px 0 8px; font-size:15px; font-weight:700; }
.row { width:100%; gap:14px; text-align:left; padding:11px 5px; border-bottom:1px solid #d3deeb; font-size:15px; }
.row small { font:600 12px var(--font-mono); color:var(--color-slate); }
.row svg { margin-left:auto; }
.row.active,.row:hover,.outline-button:enabled:hover,.expand:hover { color:var(--accent); background:white; }
.action,.chip { padding:8px 10px; font-size:13px; background:white; border-radius:9px; color:var(--accent); }
.area {
  display:grid; grid-template-columns:auto 1fr auto; align-items:start; gap:14px;
  width:100%; padding:14px 0; border-top:1px solid #cdd9e7;
  text-align:left; font-size:15px; line-height:1.45; color:var(--color-slate); font-weight:400;
}
.area small { font:600 13px var(--font-mono); color:var(--accent); margin-top:4px; }
.area strong { display:block; font-size:17px; color:var(--color-ink); margin-bottom:3px; }
.area:hover strong,.area:hover svg { color:var(--accent); }
.area svg { margin-top:4px; }
.progress { color:var(--color-ink); font-size:14px; font-weight:600; }
.stop { display:block; width:100%; text-align:left; font-size:12px; color:var(--color-slate); }
.stop:is(:hover,[aria-current]) { color:var(--accent); }
.bar { display:block; height:5px; border-radius:8px; background:#cedae7; margin-bottom:5px; }
.done,.stop:hover .bar { background:var(--color-signal); }
.detail.inspector { outline:none; background:white; border:1px solid var(--line); border-radius:16px; padding:0 18px 22px; }
.detail h2 { font-size:26px; }
.detail p { font-size:15px; }
.detail .chip,.detail .action { background:var(--color-mist); }
.detail .chip[aria-pressed=true] { background:var(--color-signal); }
.layer-path,.layer-path div,.path-icon { display:flex; align-items:center; gap:4px; }
.layer-path { position:sticky; top:0; z-index:2; background:white; border-bottom:1px solid var(--line); padding:10px 0; }
.layer-path div { flex:1; flex-wrap:wrap; }
.layer-path button { color:var(--accent); font-size:13px; padding:4px 0; }
.layer-path button:hover { text-decoration:underline; }
.layer-path div svg { width:12px; height:12px; color:var(--color-slate); }
.layer-path .path-icon { justify-content:center; width:30px; height:32px; border-radius:8px; color:var(--color-slate); }
.path-icon:hover { background:var(--color-mist); }
.module-row[aria-current] { color:var(--accent); background:#e2f7ed; box-shadow:inset 3px 0 var(--accent); }
.module-row[aria-current] svg { color:inherit; }
@container atlas (min-width:1051px) {
  .frame.layered { grid-template-columns:minmax(218px,22fr) minmax(0,47fr) minmax(320px,31fr); gap:1.4cqw; }
  .atlas:is(.standalone,:fullscreen) .frame.layered { max-width:96rem; padding-inline:2.5cqw; }
  .layered .directory { grid-column:1; padding-right:0; }
  .layered .module-area h3 button { font-size:15px; gap:8px; }
  .layered .module-list p { display:none; }
  .detail { grid-column:3; }
}
@container atlas (max-width:1050px) {
  .layered .directory { display:none; }
}
@container atlas (min-width:901px) and (max-width:1050px) {
  .frame.layered { grid-template-columns:56fr 44fr; }
  .layered .world { grid-column:1; }
  .detail { grid-column:2; }
}
@container atlas (max-width: 900px) {
  .atlas:not(.standalone):not(:fullscreen) .frame:has(.module-area) { height:calc(clamp(330px,65cqw,465px) + 490px); }
  .directory { padding-block:0; }
  .detail .package-link { font-size:12px; }
  .module-area h3 button { padding:12px 4px; font-size:16px; }
  .module-row { min-height:42px; font-size:14px; }
  .module-area .module-list p { margin:0 0 10px 4px; }
  .module-list { padding-bottom:10px; }
  .groups .chip { font-size:12px; padding:7px; }
  .sections { gap:clamp(10px,4cqw,20px); }
  .sections button { font-size:clamp(12px,3.5cqw,14px); padding:12px 2px 9px; }
  .frame { grid-template-columns:1fr; grid-template-rows:clamp(330px,65cqw,465px) minmax(0,1fr); gap:0; padding-block:10px; }
  .atlas:not(.standalone):not(:fullscreen) .frame { height:clamp(730px,98cqw,795px); }
  .atlas:not(.standalone):not(:fullscreen) .frame:has(.overview) { height:auto; grid-template-rows:clamp(330px,65cqw,465px) auto; }
  .atlas:fullscreen .frame,.standalone .frame { grid-template-rows:clamp(300px,45dvh,465px) minmax(0,1fr); }
  .world { grid-column:1; grid-row:1; }
  .inspector { grid-row:2; padding:14px 0; }
  .overview p:not(.kicker) { font-size:15px; line-height:1.4; }

  .area { font-size:13px; padding:8px 0; gap:8px; }
  .area strong { font-size:15px; margin:0; }
  .overview h2 { margin:6px 0 12px; }
  .overview { padding-bottom:22px; }
  .outline-button,.primary { padding:9px; font-size:12px; gap:5px; }
  .expand { padding:8px; }
  .progress { font-size:12px; }
  footer { padding-block:10px; gap:8px; min-height:90px; }
  .marker { display:none; }
  .stop { padding-block:5px; }
  h2 { margin:10px 0; }
}
</style>
