<script setup lang="ts">
import { ArrowUpRight, ChevronRight, RotateCcw, RotateCw } from 'lucide-vue-next'
import { sourceUrl } from '~/utils/release'

const feature = (slug: string) => '/developers/features/' + slug
const contract = (slug: string) => '/developers/contracts/' + slug

const gateway = {
  name: 'Gateway', icon: 'website' as const, area: 'Request path',
  description: 'Follow a request from Caddy through the gateway checks to the upstream server. The gate runs the checks in order and decides whether to forward the request.',
  links: {
    'Ingress & reverse proxy': feature('ingress-and-proxy'),
    'Website selection': feature('websites-and-scope'),
    'Order of checks': contract('ingress-order'),
    'Limits & waiting page': feature('hard-limits-and-waiting-page'),
    'Go packages & layers': sourceUrl('gateway/ARCHITECTURE.md'),
  },
}

const modules = [
  {
    name: 'Portal API', icon: 'visitor' as const, area: '/integration/v0',
    description: 'A hosting portal opens a session for one website. Its customers can inspect events, manage exceptions and change access settings for that site.',
    links: {
      'Interactive OpenAPI': '/api?spec=integration',
      'Sessions & permissions': feature('integration-api'),
      'Website scope': contract('website-scope'),
      'Access & maintenance': feature('access-lock-and-maintenance'),
    },
  },
  {
    name: 'Lab & Relay', icon: 'lab' as const, area: 'Prototype · Test lab only',
    description: 'Schild Lab evaluates signals and signs rule bundles in the Docker test lab. Relays distribute them. The released gateway runs independently of this network.',
    links: {
      'Network prototype': feature('federated-network-prototype'),
      'Signal format': contract('signal'),
      'Co-signing': contract('cosign'),
      'Relay stream': contract('stream'),
    },
  },
  {
    name: 'Cluster', icon: 'peers' as const, area: 'Gateway peers',
    description: 'Several gateways can serve the same websites. See how peers exchange configuration and what happens when a node loses contact.',
    links: {
      'Peer coordination': feature('cluster'),
      'Cluster protocol': contract('cluster'),
      'Distributed waves': feature('distributed-waves'),
    },
  },
  {
    name: 'Protection', icon: 'shield' as const, area: 'Gateway modules',
    description: 'The web application firewall inspects requests against rules. Other modules track request rates, verify crawlers and challenge browsers.',
    links: {
      'WAF & rule sets': feature('waf-and-rules'),
      'Behaviour & rate limits': feature('behaviour-and-rate-limits'),
      'Bots & crawlers': feature('bots-and-crawlers'),
      'Browser checks': feature('browser-check'),
      'Allowlists & blocks': feature('allowlist-and-blocks'),
    },
  },
  {
    name: 'Agent API', icon: 'crawler' as const, area: '/agent/v0',
    description: 'Automate gateway operations with a scoped token. Read live metrics, investigate requests or test a rule before applying it.',
    links: {
      'Interactive OpenAPI': '/api',
      'Tokens & operations': feature('agent-api'),
      'Monitoring & requests': feature('monitoring-and-request-ring'),
      'Rules & exceptions': feature('waf-and-rules'),
      'Blocks': feature('allowlist-and-blocks'),
    },
  },
  {
    name: 'Dashboard', icon: 'dashboard' as const, area: '/api/v0 · Internal',
    description: 'The gateway serves its own dashboard. Operators use it to inspect traffic, manage websites and review changes through the internal dashboard API.',
    links: {
      'Dashboard & privacy': feature('gateway-dashboard'),
      'Dashboard OpenAPI': sourceUrl('contracts/api/client-dashboard.openapi.yaml'),
      'Traffic monitoring': feature('monitoring-and-request-ring'),
      'Audit log & host checks': feature('audit-log-and-server-check'),
    },
  },
]

const system = [gateway, ...modules]
const code = (file: string) => sourceUrl('gateway/internal/' + file + '.go')
const gate = {
  ...gateway, name: 'Gate', area: 'internal/gate',
  description: 'Caddy hands each request to the gate. The gate checks access, evaluates rules and decides whether to stop the request or pass it on. Select a module to see how it connects to the gate.',
  links: { 'Gate stages': code('gate/doc'), ...gateway.links },
}
const components = [
  gate,
  {
    name: 'Proxy', icon: 'website-unprotected', area: 'Gate → Proxy',
    description: 'If the gate allows the request, Caddy continues to the next handler. The reverse proxy forwards it to the upstream server.',
    links: { 'Proxy mode': feature('ingress-and-proxy'), 'Caddy handler': code('hotpath/caddymod/caddymod') },
  },
  {
    name: 'Browser', icon: 'visitor', area: 'Gate ↔ Browser check',
    description: 'When a policy requires verification, the gate can return a browser challenge before the request reaches the application.',
    links: { 'Browser verification': feature('browser-check'), 'Challenge format': contract('human-check'), 'Gate integration': code('gate/humancheck') },
  },
  {
    name: 'Limits', sync: 'Counters', icon: 'dashboard', area: 'Gate ↔ Rate limits',
    description: 'The gate checks request rates against local counters. Cluster peers share counter updates in the background so a limit can account for traffic across gateways.',
    links: { 'Rate limits': feature('behaviour-and-rate-limits'), 'Resource limits': feature('hard-limits-and-waiting-page'), 'Gate integration': code('gate/behaviour') },
  },
  {
    name: 'Caddy', sync: 'Routes', icon: 'relay', area: 'Caddy → Gate',
    description: 'The Schild handler sends the request to the gate before a rewrite can change the input under inspection.',
    links: { 'Ingress': feature('ingress-and-proxy'), 'Handler order': contract('ingress-order'), 'Caddy module': code('hotpath/caddymod/caddymod') },
  },
  {
    name: 'Access', sync: 'Settings', icon: 'log', area: 'Gate ↔ Access checks',
    description: 'The gate checks the policy for the requested website. Access locks and maintenance rules can stop the request here.',
    links: { 'Access & maintenance': feature('access-lock-and-maintenance'), 'Website scope': feature('websites-and-scope'), 'Access checks': code('gate/access') },
  },
  {
    name: 'WAF', sync: 'Settings', icon: 'shield', area: 'Gate ↔ WAF',
    description: 'The gate runs the firewall inspection with a time budget. Rule matches inform the decision. If inspection fails, the gate returns HTTP 503.',
    links: { 'Rules & exceptions': feature('waf-and-rules'), 'Evaluation': code('gate/evaluate'), 'Rule handling': code('gate/rules') },
  },
] as const

const flows = [
  { name: 'Blocks', description: 'When a peer blocks an incident or lifts a block, it shares the signed record. Other peers verify it and update their local state.', spec: 'allowlist-and-blocks' },
  { name: 'Counters', description: 'Peers exchange rate-limit and behaviour counters every second. Each gateway checks requests against its local state without waiting for a peer.', spec: 'behaviour-and-rate-limits' },
  { name: 'Routes', description: 'Peers share website routes created through the dashboard API. Each gateway keeps its own Caddyfile and schild.yaml.', spec: 'websites-and-scope' },
  { name: 'Metrics', description: 'Peers share metric buckets and server reports. Operators can inspect cluster traffic from any gateway dashboard.', spec: 'monitoring-and-request-ring' },
  { name: 'Settings', description: 'Peers share rule exceptions and crawler policies. Files deployed by operators, including rules.d, stay on each server.', spec: 'waf-and-rules' },
]
const cluster = modules.find(node => node.icon === 'peers')!
const level = ref<'system' | 'gateway' | 'cluster'>('system')
const nodes = computed(() => level.value === 'gateway' ? components : system)
type MapNode = typeof system[number] | typeof components[number]
const selected = shallowRef<MapNode>(gateway)
const flow = shallowRef(flows[0]!)
const details = computed(() => level.value === 'cluster' ? {
  name: flow.value.name, area: 'Cluster · Peer sync', description: flow.value.description,
  links: { 'Feature spec': feature(flow.value.spec), ...cluster.links, 'Mesh implementation': code('cluster/mesh') },
} : selected.value)
const related = computed(() => {
  const node = selected.value
  if ('sync' in node) {
    const item = flows.find(f => f.name === node.sync)
    if (item) return { label: 'Trace cluster ' + item.name.toLowerCase(), node: cluster, flow: item }
  }
  if (node === gateway || level.value === 'cluster') return { label: 'Explore gateway modules', node: gateway }
  if (node === cluster) return { label: 'Explore peer sync', node: cluster }
})
const turn = ref(0)
const back = ref<HTMLButtonElement>()
const scene = ref<HTMLElement>()

function openNode(node: MapNode, initialFlow = flows[0]!) {
  if (node !== gateway && node !== cluster) {
    selected.value = node
    return
  }
  level.value = node === gateway ? 'gateway' : 'cluster'
  selected.value = node === gateway ? gate : cluster
  flow.value = initialFlow
  nextTick(() => {
    back.value?.focus({ preventScroll: true })
    if (scene.value && scene.value.getBoundingClientRect().top < 60) scene.value.scrollIntoView({ block: 'start' })
  })
}

function overview() {
  const parent = level.value === 'gateway' ? gateway : cluster
  level.value = 'system'
  selected.value = parent
  nextTick(() => scene.value?.querySelector<HTMLButtonElement>('[aria-pressed=true]')?.focus({ preventScroll: true }))
}
</script>

<template>
  <section class="atlas mt-8 overflow-hidden rounded-card border border-mist-line shadow-sm" aria-label="Explore Schild architecture">
    <div class="frame">
      <div ref="scene" class="scene bg-mist" @keydown.esc="level !== 'system' && overview()">
        <div class="relative z-10 flex items-center justify-between px-4 pt-3">
          <h2 v-if="level === 'system'" class="kicker">System map</h2>
          <h2 v-else class="flex items-center gap-2 text-sm font-bold">
            <button ref="back" type="button" class="kicker cursor-pointer py-2 hover:underline" @click="overview">← System map</button>
            {{ level === 'gateway' ? 'Gateway' : 'Cluster' }}
          </h2>
          <div v-if="level !== 'cluster'" class="flex gap-1">
            <button type="button" class="turn" aria-label="Rotate left" @click="turn--"><RotateCcw class="size-4" /></button>
            <button type="button" class="turn" aria-label="Rotate right" @click="turn++"><RotateCw class="size-4" /></button>
          </div>
        </div>
        <div v-if="level === 'cluster'" class="relative px-4 pb-5 text-center">
          <div class="mesh">
            <svg class="absolute inset-0 size-full" viewBox="0 0 320 250" aria-hidden="true">
              <path d="M160 45L45 190H275Z" fill="none" stroke="var(--color-signal)" stroke-width="2" stroke-dasharray="6 4" />
            </svg>
            <div v-for="peer in ['A', 'B', 'C']" :key="peer" class="server">
              <IsoIcon type="website" standalone :size="58" state="active" />
              <span class="rounded-full bg-white px-2 py-1 text-xs font-semibold">Peer {{ peer }}</span>
            </div>
            <strong class="absolute left-1/2 top-[56%] -translate-1/2 rounded-full bg-white px-2 py-1 text-sm text-signal-deep">↔ {{ flow.name }}</strong>
          </div>
          <div class="flex flex-wrap justify-center gap-2" role="group" aria-label="Data exchanged between peers">
            <button v-for="item in flows" :key="item.name" type="button" :aria-pressed="flow === item"
              class="cursor-pointer rounded-full bg-white px-3 py-2 text-xs font-semibold aria-pressed:bg-signal aria-pressed:text-white"
              aria-controls="module-details" @click="flow = item">{{ item.name }}</button>
          </div>
          <p class="mt-3 text-xs text-slate">Example with 3 peers · Clusters support 2–16 gateways</p>
        </div>
        <div v-else class="stage relative">
          <div class="board" :style="{ '--turn': turn * 60 + 'deg' }">
            <svg class="pointer-events-none absolute inset-0 size-full" viewBox="-100 -100 200 200" fill="none" aria-hidden="true">
              <circle r="84" stroke="var(--color-ink-muted)" stroke-dasharray="1 3" stroke-width=".4" />
              <circle r="33" stroke="var(--color-mist-line)" stroke-width=".4" />
              <g v-for="(node, i) in nodes.slice(1)" :key="node.name" :transform="'rotate(' + i * 60 + ')'"
                :stroke="node === selected ? 'var(--color-signal)' : 'var(--color-ink-muted)'">
                <path d="M0 0H40L48 8H84M0 0H42L50 5H84" stroke-width=".65" :stroke-dasharray="node.icon === 'lab' ? '2 2' : undefined" />
                <rect v-if="level === 'gateway'" x="30" y="-4" width="46" height="16" stroke="none" fill="transparent"
                  class="pointer-events-auto cursor-pointer" @click="openNode(node)" />
                <circle cx="56" cy="5" r="1.5" fill="white" />
              </g>
            </svg>
            <button v-for="(node, i) in nodes" :key="node.name" type="button"
              class="node" :class="{ core: !i }" :style="{ '--angle': (i - 1) * 60 + 'deg' }"
              :aria-pressed="selected === node" aria-controls="module-details" @click="openNode(node)">
              <span class="model">
                <BrandMark v-if="node.icon === 'shield'" shield="var(--color-signal)" />
                <template v-else-if="node.icon === 'peers'">
                  <IsoIcon v-for="peer in 3" :key="peer" class="peer" type="website" standalone />
                </template>
                <IsoIcon v-else :type="node.icon" standalone :state="node === selected ? 'active' : 'normal'" />
              </span>
              <span class="caption">{{ node.name }}</span>
            </button>
          </div>
        </div>
        <p v-if="level !== 'cluster'" class="absolute inset-x-0 bottom-3 text-center text-xs text-slate">
          <template v-if="level === 'system'">Open Gateway or Cluster to see connections.</template>
          <template v-else>{{ selected === gate ? 'Choose a module to trace its connection.' : selected.area }}</template>
        </p>
      </div>
      <div id="module-details" class="bg-white p-5" aria-live="polite">
        <p class="font-mono text-xs font-semibold text-signal-deep">{{ details.area }}</p>
        <h3 class="mt-1 font-display text-2xl font-bold tracking-tight">{{ details.name }}</h3>
        <p class="mt-2 text-sm leading-relaxed text-slate">{{ details.description }}</p>
        <button v-if="related" type="button"
          class="mt-3 cursor-pointer text-sm font-semibold text-signal-deep hover:underline"
          @click="openNode(related.node, related.flow)">
          {{ related.label }} →
        </button>
        <ul class="mt-4 divide-y divide-line border-t border-line">
          <li v-for="(url, label) in details.links" :key="url">
            <NuxtLink :to="url" class="flex items-center justify-between gap-2 py-2.5 text-sm font-semibold hover:text-signal-deep hover:underline">
              {{ label }}
              <ArrowUpRight v-if="url.startsWith('https:')" class="size-4" aria-hidden="true" />
              <ChevronRight v-else class="size-4 text-signal-deep" aria-hidden="true" />
            </NuxtLink>
          </li>
        </ul>
      </div>
    </div>
  </section>
</template>

<style scoped>
.mesh { position: relative; width: min(100%, 340px); aspect-ratio: 320 / 250; margin: 8px auto 16px; }
.server { position: absolute; display: grid; justify-items: center; transform: translate(-50%, -50%); }
.server:nth-of-type(1) { left: 50%; top: 18%; }
.server:nth-of-type(2) { left: 14%; top: 76%; }
.server:nth-of-type(3) { left: 86%; top: 76%; }
.atlas { container-type: inline-size; }
.frame { display: grid; }
@container (min-width: 46rem) {
  .frame { grid-template-columns: 1fr 19rem; }
}
.scene {
  position: relative;
  overflow: hidden;
  container-type: inline-size;
}
.scene::before {
  content: '';
  position: absolute;
  inset: 0;
  background: radial-gradient(var(--color-ink-muted) .8px, transparent 1px) center / 18px 18px;
  opacity: .4;
  mask-image: radial-gradient(ellipse, black, transparent 90%);
}
.turn {
  display: grid;
  place-items: center;
  width: 2.25rem;
  height: 2.25rem;
  border-radius: 50%;
  background: white;
  border: 1px solid var(--color-mist-line);
  cursor: pointer;
}
.turn:hover { background: var(--color-ink); color: white; }
.stage {
  display: grid;
  place-items: center;
  min-height: clamp(310px, 64cqw, 370px);
  margin-bottom: 50px;
}
.board, .node { transform-style: preserve-3d; }
.board {
  --tilt: 46deg;
  --radius: min(39cqw, 224px);
  --size: clamp(44px, 12cqw, 70px);
  width: min(94cqw, 540px);
  aspect-ratio: 1;
  position: absolute;
  transform: rotateX(var(--tilt)) rotateZ(var(--turn));
}
.node {
  position: absolute;
  inset: 0;
  margin: auto;
  width: var(--size);
  height: var(--size);
  cursor: pointer;
  transform: rotateZ(var(--angle)) translateX(var(--radius)) rotateZ(calc(-1 * (var(--angle) + var(--turn))));
}
.core {
  width: calc(var(--size) * 1.42);
  height: calc(var(--size) * 1.42);
  transform: rotateZ(calc(-1 * var(--turn)));
}
.model {
  position: absolute;
  inset: 0;
  transform: rotateX(calc(-1 * var(--tilt))) translateZ(55px);
  filter: drop-shadow(0 5px 3px rgb(10 26 51 / 12%));
}
.model svg { width: 100%; height: 100%; }
.model .peer { width: 55%; height: 55%; position: absolute; top: 0; left: 22%; }
.model .peer:nth-child(2) { top: 30%; left: 0; }
.model .peer:nth-child(3) { top: 30%; left: 45%; }
.node:is(:hover, :focus-visible) .model { translate: 0 -5px; }
.caption {
  position: absolute;
  left: 50%;
  top: 50%;
  transform-origin: top;
  transform: translateX(-50%) rotateX(calc(-1 * var(--tilt))) translateZ(70px) translateY(calc(var(--size) * .54));
  white-space: nowrap;
  font-size: clamp(11px, 2.6cqw, 13px);
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 99px;
  background: white;
  box-shadow: 0 1px 3px rgb(10 26 51 / 10%);

}
.core .caption { margin-top: calc(var(--size) * .32); }
.node[aria-pressed=true] .caption { color: white; background: var(--color-signal); }
.node:focus-visible { outline: none; box-shadow: none; }
.node:focus-visible .caption { outline: 2px solid var(--color-ink); outline-offset: 2px; }
@container (max-width: 420px) {
  .board { --tilt: 26deg; }

  .caption { padding-inline: 2px; }
}
@container (max-width: 330px) {
  .board { --radius: 36cqw; }
}
@media (prefers-reduced-motion: no-preference) {
  .board, .node { transition: transform .42s ease-in-out; }
  .model { transition: translate .2s ease; }
}
</style>
