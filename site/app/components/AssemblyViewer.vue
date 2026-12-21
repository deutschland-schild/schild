<script setup lang="ts">
import { Minus, Plus, RotateCcw, RotateCw, Scan } from 'lucide-vue-next'
import type { Part } from '~/utils/architecture'

const props = defineProps<{ nodes: readonly Part[], selected: Part, highlight: number, mesh: boolean }>()
const emit = defineEmits<{ select: [node: Part], presets: [], hover: [index: number] }>()
const system = computed(() => props.nodes[0]?.name === 'Gateway')
// Keep the request path and private management channel visually distinct.
const layout: Record<string, [number, number]> = {
  Visitor: [133,60], Crawler: [410,60],
  Gateway: [133,211], Cluster: [313,211], Application: [506,211],
  'Lab server': [133,397],
}
const visible = computed(() => system.value ? props.nodes.filter(node => layout[node.name]) : props.nodes)
const systemLinks: Record<string, string> = {
  Visitor: 'M133 60V211',
  Crawler: 'M410 60V104L133 164V211',
  Application: 'M133 211H186Q198 211 198 199V160Q198 148 210 148H421Q433 148 433 160V199Q433 211 445 211H506',
  Cluster: 'M133 211H313',
  'Lab server': 'M133 397V211',
}
const angle = ref(0)
const zoom = ref(1)
const highlighted = computed(() => props.nodes[props.highlight] ?? props.selected)
const viewport = ref<HTMLDivElement>()

// Project the outer modules onto an ellipse. Labels always stay upright.
const points = computed(() => {
  if (system.value) return visible.value.map(node => {
    const [x,y] = layout[node.name]!
    return { x,y }
  })
  const count = props.mesh ? 3 : props.nodes.length - 1
  const perimeter = Array.from({ length: count }, (_, i) => {
    const a = i * 2 * Math.PI / count + angle.value - (props.mesh ? Math.PI / 2 : 0)
    return { x: 300 + 210 * Math.cos(a), y: 235 + (props.mesh ? 138 : 162) * Math.sin(a) }
  })
  return props.mesh ? perimeter : [{ x: 300, y: 235 }, ...perimeter]
})
function position(i: number) {
  const p = points.value[i]!
  return { left: p.x / 6 + '%', top: p.y / 4.7 + '%' }
}
function wire(i: number) {
  const { x, y } = points.value[i]!
  if (system.value) return systemLinks[visible.value[i]!.name]
  return 'M300 235 L' + x + ' ' + ((235 + y) / 2) + ' L' + x + ' ' + y
}
async function scale(value: number) {
  zoom.value = Math.max(.85, Math.min(1.75, value))
  await nextTick()
  const el = viewport.value
  if (el) el.scrollTo((el.scrollWidth - el.clientWidth) / 2, (el.scrollHeight - el.clientHeight) / 2)
}
function reset() {
  angle.value = 0
  scale(1)
}
watch([system, () => props.mesh], reset)
</script>

<template>
  <div ref="viewport" class="viewport">
    <div class="plane" :class="{ system }" :style="{ '--scale': zoom }">
      <svg class="absolute inset-0 size-full" viewBox="0 0 600 470" fill="none" aria-hidden="true">
        <defs>
          <pattern id="iso-floor" width="64" height="32" patternUnits="userSpaceOnUse">
            <path d="M0 16 32 0 64 16 32 32Z" stroke="#cfdae7" stroke-width=".8" />
          </pattern>
        </defs>
        <rect class="floor" width="600" height="470" fill="url(#iso-floor)" />
        <g v-if="system">
          <rect x="3" y="3" width="594" height="118" rx="22" fill="#ffffff" fill-opacity=".72" />
          <rect x="3" y="132" width="594" height="196" rx="22" fill="#f5f9ff" stroke="#bfd1e5" />
          <rect x="3" y="339" width="594" height="128" rx="22" fill="#f1faf6" stroke="#c2e6d5" />
          <path d="M170 220H212V290H313" stroke="#90ceb0" stroke-width="2" />
          <text v-for="(y,i) in [36,165,372]" :key="y" x="22" :y="y" fill="var(--color-signal-deep)" font-size="18" font-weight="650">0{{ i + 1 }}</text>
        </g>
        <g v-if="mesh">
          <polygon :points="points.map(p => p.x + ',' + p.y).join(' ')" stroke="var(--color-signal)" stroke-width="3" stroke-dasharray="8 5" />
        </g>
        <g v-for="(node, i) in mesh ? [] : visible.slice(1)" :key="node.name" class="wire"
          :class="{ lit: node === highlighted, traffic: system && ['Visitor','Crawler','Application'].includes(node.name) }" @click="emit('select',node)">

          <path :d="wire(i + 1)" class="trace" :stroke-dasharray="node.icon === 'lab' ? '5 6' : undefined" />
          <path v-if="system && ['Visitor','Crawler','Application'].includes(node.name)" :transform="node.name === 'Visitor' ? 'translate(133 143) rotate(90)' : node.name === 'Crawler' ? 'translate(260 137) rotate(168)' : 'translate(383 148)'"
            d="M-5 -6 2 0 -5 6" stroke="var(--color-signal)" stroke-width="3" stroke-linecap="round" />
          <path :d="wire(i + 1)" stroke="transparent" stroke-width="24" />
        </g>
      </svg>
      <template v-if="mesh">
        <span v-for="(_, i) in points" :key="i" class="unit" :style="position(i)">
          <ArchitectureModel icon="website" active />
          <span class="caption">Peer {{ ['A', 'B', 'C'][i] }}</span>
        </span>
        <span class="caption exchange">↔ {{ highlighted.name }}</span>
      </template>
      <template v-else>
        <button v-if="system" class="api-label" @click="emit('select', nodes.find(node => node.name === 'Agent API')!)">Agent API</button>
        <button v-if="system" class="layer" aria-label="App presets" @click="emit('presets')">
          <span>App presets</span>
        </button>
        <button v-for="(node, i) in visible" :key="node.name" class="unit" :class="{ core: !i, lit: node === highlighted }"
          :style="position(i)" :aria-pressed="node === selected" @click="emit('select',node)"
          @mouseenter="emit('hover',nodes.indexOf(node))" @mouseleave="emit('hover',-1)" @focus="emit('hover',nodes.indexOf(node))" @blur="emit('hover',-1)">
          <ArchitectureModel :icon="node.icon" :name="node.name" :active="node === highlighted" />
          <span v-if="system && node.icon === 'lab'" class="lab-label">
            {{ node.name }}<small>Fleet management</small>
          </span>
          <span v-else class="caption">{{ node.name }}</span>
        </button>
      </template>
    </div>
  </div>
  <div class="tools">
    <button v-if="!system" aria-label="Rotate left" @click="angle -= Math.PI / 3"><RotateCcw /></button>
    <button v-if="!system" aria-label="Rotate right" @click="angle += Math.PI / 3"><RotateCw /></button>
    <button aria-label="Zoom out" :disabled="zoom <= .85" @click="scale(zoom - .15)"><Minus /></button>
    <button aria-label="Reset view" @click="reset"><Scan /></button>
    <button aria-label="Zoom in" :disabled="zoom >= 1.75" @click="scale(zoom + .15)"><Plus /></button>
  </div>
</template>

<style scoped>
.viewport { position:absolute; inset:60px 0 54px; overflow:auto; display:flex; container-type:size; }
.plane { position:relative; flex:none; margin:auto; width:calc(min(99cqw, 125cqh) * var(--scale)); aspect-ratio:600/470; }
.floor { mask-image:radial-gradient(ellipse,black 30%,transparent 73%); }
.wire, button { cursor:pointer; }
.trace { stroke:#97aec8; stroke-width:1.75; stroke-dasharray:4 5; }
.traffic .trace, .lit .trace, .wire:hover .trace { stroke:var(--color-signal); stroke-width:2.5; stroke-dasharray:none; }
.unit { position:absolute; width:16%; aspect-ratio:1; transform:translate(-50%,-50%); border-radius:20%; }
.core { width:22%; }
.caption {
  position:absolute; left:50%; top:80%; transform:translateX(-50%);
  background:white; border:1px solid var(--color-mist-line); box-shadow:0 2px 6px #152b4510;
  white-space:nowrap; font-size:clamp(11px,2.2cqw,15px); font-weight:650; border-radius:100px; padding:.2em .6em;
}
.lit .caption,.exchange { color:white; background:var(--color-signal-deep); }
.exchange { top:47%; }
.system .unit { width:14%; }
.system .core { width:18%; }
.lab-label {
  position:absolute; left:110%; top:50%; transform:translateY(-50%); text-align:left;
  white-space:nowrap; font-size:clamp(12px,2.5cqw,17px); font-weight:650;
}
.lab-label small { display:block; font-weight:500; color:var(--color-signal-deep); }
.lit .lab-label { color:var(--color-signal-deep); text-decoration:underline; }
.system .unit.lit { z-index:1; }
.system .trace { stroke:#577ca1; }
.system .traffic .trace { stroke:var(--color-signal); }
.layer,.api-label {
  position:absolute; transform:translateX(-50%); white-space:nowrap; z-index:2;
  font-size:clamp(10px,1.9cqw,14px); font-weight:650;
}
.layer {
  left:52.2%; top:60%; padding:.22em .75em; border-radius:8px;
  color:var(--color-signal-deep); background:var(--color-signal-tint);
  border:1px solid #90ceb0; box-shadow:0 3px 0 #b8e4cf;
}
.api-label { left:22%; top:67%; color:#345678; background:var(--color-mist); padding:0 4px; border-radius:4px; }
.api-label:hover,.layer:hover { background:white; }
.tools {
  display:flex; position:absolute; bottom:4px; left:50%; transform:translateX(-50%); padding:4px;
  background:white; border:1px solid var(--color-mist-line); border-radius:14px; box-shadow:0 4px 12px #24364e08;
}
.tools button { padding:9px 12px; border-radius:9px; }
.tools svg { width:17px; height:17px; }
.tools button:hover { color:var(--color-signal-deep); background:var(--color-signal-tint); }
.tools button:disabled { opacity:.4; cursor:default; }
@container (max-width: 470px) {
  .viewport { inset:48px 0 53px; }
  .tools { bottom:5px; }
  .tools button { padding:7px 10px; }
  .caption { padding-inline:4px; }
  .system .caption { font-size:10px; }

}
</style>
