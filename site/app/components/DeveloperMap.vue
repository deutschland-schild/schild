<script setup lang="ts">
import { ArrowUpRight, Boxes, Braces, ChevronRight, FlaskConical, Monitor, Network, RotateCcw, RotateCw, ShieldCheck } from 'lucide-vue-next'
import { sourceUrl } from '~/utils/release'

const feature = (slug: string) => '/developers/features/' + slug
const contract = (slug: string) => '/developers/contracts/' + slug

const gateway = {
  name: 'Gateway', icon: null, area: 'Request path',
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
    name: 'Portal API', icon: Boxes, area: '/integration/v0',
    description: 'A hosting portal opens a session for one website. Its customers can inspect events, manage exceptions and change access settings for that site.',
    links: {
      'Interactive OpenAPI': '/api?spec=integration',
      'Sessions & permissions': feature('integration-api'),
      'Website scope': contract('website-scope'),
      'Access & maintenance': feature('access-lock-and-maintenance'),
    },
  },
  {
    name: 'Lab & Relay', icon: FlaskConical, area: 'Prototype · Test lab only',
    description: 'Schild Lab evaluates signals and signs rule bundles in the Docker test lab. Relays distribute them. The released gateway runs independently of this network.',
    links: {
      'Network prototype': feature('federated-network-prototype'),
      'Signal format': contract('signal'),
      'Co-signing': contract('cosign'),
      'Relay stream': contract('stream'),
    },
  },
  {
    name: 'Cluster', icon: Network, area: 'Gateway peers',
    description: 'Several gateways can serve the same websites. See how peers exchange configuration and what happens when a node loses contact.',
    links: {
      'Peer coordination': feature('cluster'),
      'Cluster protocol': contract('cluster'),
      'Distributed waves': feature('distributed-waves'),
    },
  },
  {
    name: 'Protection', icon: ShieldCheck, area: 'Gateway modules',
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
    name: 'Agent API', icon: Braces, area: '/agent/v0',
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
    name: 'Dashboard', icon: Monitor, area: '/api/v0 · Internal',
    description: 'The gateway serves its own dashboard. Operators use it to inspect traffic, manage websites and review changes through the internal dashboard API.',
    links: {
      'Dashboard & privacy': feature('gateway-dashboard'),
      'Dashboard OpenAPI': sourceUrl('contracts/api/client-dashboard.openapi.yaml'),
      'Traffic monitoring': feature('monitoring-and-request-ring'),
      'Audit log & host checks': feature('audit-log-and-server-check'),
    },
  },
]

const nodes = [gateway, ...modules]
const selected = shallowRef<(typeof nodes)[number]>(gateway)
const turn = ref(0)
</script>

<template>
  <section class="atlas mt-8 overflow-hidden rounded-2xl border border-line" aria-label="Explore Schild architecture">
    <div class="frame">
      <div class="scene">
        <div class="relative z-10 flex items-center justify-between px-4 pt-3">
          <h2 class="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider">
            <Boxes class="size-4 text-emerald-300" /> System map
          </h2>
          <div class="flex gap-1">
            <button type="button" class="turn" aria-label="Rotate left" @click="turn--"><RotateCcw class="size-4" /></button>
            <button type="button" class="turn" aria-label="Rotate right" @click="turn++"><RotateCw class="size-4" /></button>
          </div>
        </div>
        <div class="stage relative">
          <div class="board" :style="{ '--turn': turn * 60 + 'deg' }">
            <svg class="pointer-events-none absolute inset-0 size-full" viewBox="-100 -100 200 200" fill="none" aria-hidden="true">
              <circle r="84" stroke="#688ca5" stroke-dasharray="1 3" stroke-width=".4" />
              <circle r="33" stroke="#507092" stroke-width=".4" />
              <g v-for="(node, i) in modules" :key="node.name" :transform="'rotate(' + i * 60 + ')'"
                :stroke="node === selected ? '#67ffcb' : '#6695ad'">
                <path d="M0 0H40L48 8H84M0 0H42L50 5H84" stroke-width=".65" :stroke-dasharray="node.icon === FlaskConical ? '2 2' : undefined" />
                <circle cx="56" cy="5" r="1.5" fill="#102741" />
              </g>
            </svg>
            <button v-for="(node, i) in nodes" :key="node.name" type="button"
              class="node" :class="{ core: !i }" :style="{ '--angle': (i - 1) * 60 + 'deg' }"
              :aria-pressed="selected === node" aria-controls="module-details" @click="selected = node">
              <span class="chip">
                <span class="plate base" />
                <span class="plate middle" />
                <span class="plate lid">
                  <component :is="node.icon" v-if="node.icon" class="size-1/2" aria-hidden="true" />
                  <BrandMark v-else class="size-3/5" shield="#0a2637" heart="#78ffce" />
                </span>
              </span>
              <span class="caption">{{ node.name }}</span>
            </button>
          </div>
        </div>
        <p class="absolute inset-x-0 bottom-3 text-center text-xs text-slate-300">Select a component to explore its modules.</p>
      </div>
      <div id="module-details" class="bg-paper p-5" aria-live="polite">
        <p class="font-mono text-xs font-semibold text-link">{{ selected.area }}</p>
        <h3 class="mt-1 text-xl font-bold tracking-tight">{{ selected.name }}</h3>
        <p class="mt-2 text-sm leading-relaxed text-slate">{{ selected.description }}</p>
        <ul class="mt-4 divide-y divide-line border-t border-line">
          <li v-for="(url, label) in selected.links" :key="url">
            <NuxtLink :to="url" class="flex items-center justify-between gap-2 py-2.5 text-sm font-semibold hover:text-link hover:underline">
              {{ label }}
              <ArrowUpRight v-if="url.startsWith('https:')" class="size-4" aria-hidden="true" />
              <ChevronRight v-else class="size-4 text-link" aria-hidden="true" />
            </NuxtLink>
          </li>
        </ul>
      </div>
    </div>
  </section>
</template>

<style scoped>
.atlas { container-type: inline-size; }
.frame { display: grid; }
@container (min-width: 46rem) {
  .frame { grid-template-columns: 1fr 19rem; }
}
.scene {
  position: relative;
  overflow: hidden;
  color: white;
  background: radial-gradient(ellipse at center, #183d51, #0a1a33 75%);
  container-type: inline-size;
}
.scene::before {
  content: '';
  position: absolute;
  inset: 0;
  background: radial-gradient(#8bc8ff38 1px, transparent 1px) center / 16px 16px;
  mask-image: radial-gradient(ellipse, black, transparent 90%);
}
.turn {
  display: grid;
  place-items: center;
  width: 2.25rem;
  height: 2.25rem;
  border-radius: .6rem;
  background: #ffffff0d;
  border: 1px solid #ffffff30;
  cursor: pointer;
}
.turn:hover { background: #ffffff25; }
.stage {
  display: grid;
  place-items: center;
  min-height: clamp(310px, 64cqw, 370px);
  margin-bottom: 50px;
}
.board, .node, .chip { transform-style: preserve-3d; }
.board {
  --tilt: 46deg;
  --radius: min(39cqw, 224px);
  --size: clamp(42px, 11cqw, 64px);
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
.chip {
  display: block;
  width: 100%;
  height: 100%;
  transform: rotateZ(45deg);
}
.plate {
  position: absolute;
  inset: 0;
  border-radius: 20%;
  border: 1px solid #8bc5ef;
  background: linear-gradient(125deg, #355e80, #142d4a);
  box-shadow: 3px 3px 0 #091e38, 4px 4px 0 #5383a9;
}
.base { box-shadow: 3px 3px 0 #091e38, 7px 7px 15px #030e20; }
.middle { transform: translateZ(7px); }
.lid {
  display: grid;
  place-items: center;
  color: #d3efff;
  transform: translateZ(14px);
}
.lid svg { transform: rotate(-45deg); }
.core .lid { background: #7fffd0; }
.node[aria-pressed=true] .plate {
  border-color: #9fffe0;
  box-shadow: 3px 3px #085856, 4px 4px #52efbd, 0 0 22px #44ffc952;
}
.node[aria-pressed=true] .lid { background: linear-gradient(145deg, #ccffef, #47e5ac); color: #09243c; }
.node:is(:hover, :focus-visible) .lid { transform: translateZ(23px); }
.caption {
  position: absolute;
  left: 50%;
  top: 125%;
  transform-origin: top;
  transform: translateX(-50%) rotateX(calc(-1 * var(--tilt))) translateZ(70px);
  white-space: nowrap;
  font-size: clamp(11px, 2.6cqw, 13px);
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 5px;
  background: #0a1a33;
}
.node[aria-pressed=true] .caption { color: #80ffce; }
.node:focus-visible { outline: none; box-shadow: none; }
.node:focus-visible .caption { outline: 2px solid white; }
@container (max-width: 420px) {
  .board { --tilt: 26deg; }

  .caption { padding-inline: 2px; }
}
@container (max-width: 330px) {
  .board { --radius: 36cqw; }
}
@media (prefers-reduced-motion: no-preference) {
  .board, .node, .lid { transition: transform .42s ease-in-out; }
}
</style>
