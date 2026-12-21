<script setup lang="ts">
import { Minus, Plus, RotateCcw, RotateCw, Scan } from 'lucide-vue-next'
import type { Part } from '~/utils/architecture'

const props = defineProps<{ nodes: readonly Part[], selected: Part, highlight: number, mesh: boolean }>()
const emit = defineEmits<{ select: [node: Part], hover: [index: number] }>()
const angle = ref(0)
const zoom = ref(1)
const highlighted = computed(() => props.nodes[props.highlight] ?? props.selected)
const viewport = ref<HTMLDivElement>()

// Project the outer modules onto an ellipse. Labels always stay upright.
const points = computed(() => {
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
watch(() => props.mesh, reset)
</script>

<template>
  <div ref="viewport" class="viewport">
    <div class="plane" :style="{ '--scale': zoom }">
      <svg class="absolute inset-0 size-full" viewBox="0 0 600 470" fill="none" aria-hidden="true">
        <g v-if="mesh">
          <polygon :points="points.map(p => p.x + ',' + p.y).join(' ')" stroke="var(--color-signal)" stroke-width="3" stroke-dasharray="8 5" />
        </g>
        <g v-for="(node, i) in mesh ? [] : nodes.slice(1)" :key="node.name" class="wire"
          :class="{ lit: node === highlighted }" @click="emit('select',node)">
          <path :d="wire(i + 1)" stroke="white" stroke-width="10" />
          <path :d="wire(i + 1)" class="trace" :stroke-dasharray="node.icon === 'lab' ? '5 6' : undefined" />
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
        <button v-for="(node, i) in nodes" :key="node.name" class="unit" :class="{ core: !i, lit: node === highlighted }"
          :style="position(i)" :aria-pressed="node === selected" @click="emit('select',node)"
          @mouseenter="emit('hover',i)" @mouseleave="emit('hover',-1)" @focus="emit('hover',i)" @blur="emit('hover',-1)">
          <ArchitectureModel :icon="node.icon" :name="node.name" :active="node === highlighted" />
          <span class="caption">{{ node.name }}</span>
        </button>
      </template>
    </div>
  </div>
  <div class="tools">
    <button aria-label="Rotate left" @click="angle -= Math.PI / 3"><RotateCcw /></button>
    <button aria-label="Rotate right" @click="angle += Math.PI / 3"><RotateCw /></button>
    <button aria-label="Zoom out" :disabled="zoom <= .85" @click="scale(zoom - .15)"><Minus /></button>
    <button aria-label="Reset view" @click="reset"><Scan /></button>
    <button aria-label="Zoom in" :disabled="zoom >= 1.75" @click="scale(zoom + .15)"><Plus /></button>
  </div>
</template>

<style scoped>
.viewport { position:absolute; inset:65px 0 68px; overflow:auto; display:flex; container-type:size; }
.plane { position:relative; flex:none; margin:auto; width:calc(min(99cqw, 125cqh) * var(--scale)); aspect-ratio:600/470; }
.wire, button { cursor:pointer; }
.trace { stroke:var(--color-ink-muted); stroke-width:2.5; }
.lit .trace, .wire:hover .trace { stroke:var(--color-signal); stroke-width:4; }
.unit { position:absolute; width:18%; aspect-ratio:1; transform:translate(-50%,-50%); border-radius:20%; }
.core { width:24%; }
.caption {
  position:absolute; left:50%; top:84%; transform:translateX(-50%);
  background:white; border:1px solid var(--color-mist-line); box-shadow:0 2px 6px #152b4510;
  white-space:nowrap; font-size:clamp(11px,2.2cqw,15px); font-weight:650; border-radius:100px; padding:.2em .6em;
}
.lit .caption,.exchange { color:white; background:var(--color-signal-deep); }
.exchange { top:47%; }
.tools {
  display:flex; position:absolute; bottom:14px; left:50%; transform:translateX(-50%); padding:4px;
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
}
</style>
