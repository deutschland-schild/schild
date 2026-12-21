<script setup lang="ts">
import { Minus, Plus, RotateCcw, RotateCw, Scan } from 'lucide-vue-next'
import type { Part } from '~/utils/architecture'

const props = defineProps<{ nodes: readonly Part[], selected: Part, highlight: number, mesh: boolean }>()
const emit = defineEmits<{ select: [node: Part], presets: [], hover: [index: number] }>()
const system = computed(() => props.nodes[0]?.name === 'Gateway')
const layout: Record<string, [number, number]> = {
  Gateway: [300,280], Visitor: [76,280], Application: [524,280],
  'Agent API': [96,72], Dashboard: [300,64], 'Portal API': [504,72],
  Cluster: [300,185], 'Lab · Fleet': [102,399], Relay: [498,399],
}
const angle = ref(0)
const zoom = ref(1)
const highlighted = computed(() => props.nodes[props.highlight] ?? props.selected)
const viewport = ref<HTMLDivElement>()

// Project the outer modules onto an ellipse. Labels always stay upright.
const points = computed(() => {
  if (system.value) return props.nodes.map(node => {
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
  if (system.value) {
    switch (props.nodes[i]!.name) {
      case 'Cluster': return 'M211 185H389L300 280Z'
      case 'Lab · Fleet': return 'M102 399L25 360V112L96 72'
      case 'Relay': return 'M498 399L440 370V335L362 280'
      case 'Agent API': return 'M96 72L211 185'
      case 'Portal API': return 'M504 72L389 185'
      case 'Dashboard': return 'M300 64V130L389 185'
      default: return 'M'+x+' '+y+'H300'
    }
  }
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
    <div class="plane" :style="{ '--scale': zoom }">
      <svg class="absolute inset-0 size-full" viewBox="0 0 600 470" fill="none" aria-hidden="true">
        <defs>
          <pattern id="iso-floor" width="64" height="32" patternUnits="userSpaceOnUse">
            <path d="M0 16 32 0 64 16 32 32Z" stroke="#cfdae7" stroke-width=".8" />
          </pattern>
        </defs>
        <rect class="floor" width="600" height="470" fill="url(#iso-floor)" />
        <path v-if="system" d="M125 232 300 121 475 232 300 366Z" fill="#f5f9ff" stroke="#b6cee6" />
        <g v-if="mesh">
          <polygon :points="points.map(p => p.x + ',' + p.y).join(' ')" stroke="var(--color-signal)" stroke-width="3" stroke-dasharray="8 5" />
        </g>
        <g v-for="(node, i) in mesh ? [] : nodes.slice(1)" :key="node.name" class="wire"
          :class="{ lit: node === highlighted, traffic: system && ['Visitor','Application'].includes(node.name) }" @click="emit('select',node)">

          <path :d="wire(i + 1)" class="trace" :stroke-dasharray="node.icon === 'lab' ? '5 6' : undefined" />
          <path v-if="system && ['Visitor','Application'].includes(node.name)" :transform="node.name === 'Visitor' ? 'translate(165 280)' : 'translate(435 280)'"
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
        <button v-if="system" class="layer" aria-label="App presets" @click="emit('presets')">
          <span>App presets</span>
        </button>
        <button v-for="(node, i) in nodes" :key="node.name" class="unit" :class="{ core: !i, lit: node === highlighted }"
          :style="position(i)" :aria-pressed="node === selected" @click="emit('select',node)"
          @mouseenter="emit('hover',i)" @mouseleave="emit('hover',-1)" @focus="emit('hover',i)" @blur="emit('hover',-1)">
          <template v-if="system && node.name === 'Cluster'">
            <IsoIcon v-for="side in ['left','right']" :key="side" standalone type="website" :class="['peer',side]" :state="node === highlighted ? 'active' : 'normal'" />
          </template>
          <ArchitectureModel v-else :icon="node.icon" :name="node.name" :active="node === highlighted" />
          <span class="caption" :class="{ center: system && node.name === 'Cluster' }">{{ node.name }}</span>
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
.peer { position:absolute; width:74%; height:74%; bottom:27%; }
.peer.left { right:105%; }
.peer.right { left:105%; }
.center { top:32%; }
.layer {
  position:absolute; left:50%; top:81%; transform:translateX(-50%);
  color:var(--color-signal-deep); background:var(--color-signal-tint);
  border:1px solid #90ceb0; border-radius:8px; padding:.28em .8em;
  font-size:clamp(11px,2.1cqw,14px); font-weight:650; white-space:nowrap;
  box-shadow:0 3px 0 #b8e4cf,0 6px 0 #d9eee2;
}
.layer:hover { background:white; }
.layer::before { content:''; position:absolute; bottom:100%; left:50%; height:1em; border-left:1px solid var(--color-signal); z-index:-1; }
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
  .layer { top:82%; }
}
</style>
